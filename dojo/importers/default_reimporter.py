import contextlib
import logging
from itertools import batched

from django.conf import settings
from django.core.exceptions import EmptyResultSet
from django.core.files.uploadedfile import TemporaryUploadedFile
from django.db import router, transaction
from django.db.models.query_utils import Q

import dojo.finding.helper as finding_helper
from dojo.celery_dispatch import dojo_dispatch_task
from dojo.finding.deduplication import (
    deduplication_ordering_key,
    find_candidates_for_deduplication_hash,
    find_candidates_for_deduplication_uid_or_hash,
    find_candidates_for_deduplication_unique_id,
    find_candidates_for_reimport_legacy,
    location_match_keys,
    locations_covered,
)
from dojo.importers.base_importer import BaseImporter, Parser, reports_a_deleted_target
from dojo.importers.base_location_manager import LocationHandler
from dojo.importers.options import ImporterOptions
from dojo.jira import services as jira_services
from dojo.models import (
    DEDUPLICATION_EXECUTION_MODE_ASYNC_WAIT,
    Development_Environment,
    Finding,
    Finding_Group,
    Notes,
    Test,
    Test_Import,
)
from dojo.tags import inheritance as tag_inheritance
from dojo.tags.inheritance import apply_inherited_tags_for_findings
from dojo.tags.utils import bulk_apply_parser_tags
from dojo.utils import perform_product_grading
from dojo.validators import clean_tags

logger = logging.getLogger(__name__)
deduplicationLogger = logging.getLogger("dojo.specific-loggers.deduplication")

# Bound IN-list size when bulk-loading rows for close_old_findings. Same bound as the
# existence lookup in finding_helper, so every id list this file sends to the database is
# chunked the same way.
_CLOSE_OLD_FINDINGS_STATUS_FIELDS_CHUNK = finding_helper.FINDING_EXISTENCE_CHUNK


class DefaultReImporterOptions(ImporterOptions):
    def validate_test(
        self,
        *args: list,
        **kwargs: dict,
    ):
        return self.validate(
            "test",
            expected_types=[Test],
            required=True,
            default=None,
            **kwargs,
        )

    def validate_environment(
        self,
        *args: list,
        **kwargs: dict,
    ):
        return self.validate(
            "environment",
            expected_types=[Development_Environment],
            required=False,
            default=None,
            **kwargs,
        )


class DefaultReImporter(BaseImporter, DefaultReImporterOptions):

    """
    The classic reimporter process used by DefectDojo

    This importer is intended to be used when mitigation of
    vulnerabilities is the ultimate tool for getting a current
    point time view of security of a given product
    """

    def __init__(self, *args, **kwargs):
        super().__init__(
            self,
            *args,
            import_type=Test_Import.REIMPORT_TYPE,
            **kwargs,
        )
        self.location_handler = LocationHandler(self.test.engagement.product)
        self.location_handler.set_test(self.test)

    @reports_a_deleted_target
    def process_scan(
        self,
        scan: TemporaryUploadedFile,
        *args: list,
        **kwargs: dict,
    ) -> tuple[Test, int, int, int, int, int, Test_Import]:
        """
        The full step process of taking a scan report, and converting it to
        findings in the database. This entails the the following actions:
        - Verify the API scan configuration (if supplied)
        - Parser the findings
        - Process the findings
        - Update the timestamps on the test
        - Update/Create import history objects
        - Send out notifications
        - Update the test progress
        """
        logger.debug(f"REIMPORT_SCAN: parameters: {locals()}")
        # Fetch the parser based upon the string version of the scan type
        parser = self.get_parser()
        # Get the findings from the parser based on what methods the parser supplies
        # This could either mean traditional file parsing, or API pull parsing
        parsed_findings = self.parse_findings(scan, parser) or []
        # The excess-duplicate delete leaves the duplicates of a test being imported alone; this
        # one is about to have its findings matched and written, so say so before the first match.
        self.lock_test_under_import(self.test)
        (
            new_findings,
            reactivated_findings,
            findings_to_mitigate,
            untouched_findings,
        ) = self.process_findings(parsed_findings, **kwargs)
        # Close any old findings in the processed list if the the user specified for that
        # to occur in the form that is then passed to the kwargs
        #
        # process_findings() tracks findings_to_mitigate as ids (M1), but
        # close_old_findings() calls .save() on each one and reads .finding_group --
        # hydrate real instances for just this batch, chunked, right before use.
        closed_findings = self.close_old_findings(
            self._hydrate_findings_for_close_old(findings_to_mitigate),
            **kwargs,
        )
        # actively_closed_matches: findings process_matched_active_finding closed inline
        # (see its docstring) rather than via close_old_findings() -- disjoint from
        # closed_findings, since _hydrate_findings_for_close_old() never loads them.
        closed_finding_ids = [f.id for f in closed_findings] + self.actively_closed_matches
        # Only their ids are read from here on: the closed findings (loaded, closed and post-processed
        # by close_old_findings()) need not stay in memory through the import history and notifications.
        del closed_findings
        # Update the timestamps of the test object by looking at the findings imported
        logger.debug("REIMPORT_SCAN: Updating test/engagement timestamps")
        # Update the timestamps of the test object by looking at the findings imported
        self.update_timestamps()
        # Update the test meta
        self.update_test_meta()
        # Update the test tags
        self.update_test_tags()
        # Save the test for changes to take affect. The engagement is only written back
        # when update_timestamps() actually moved its target end (CI/CD engagements whose
        # target end the scan date pushes out); for every other reimport there is nothing to
        # write, and saving it anyway costs a full UPDATE plus the SELECT its pre_save
        # receiver issues. A deleted engagement is still caught, by the test save above:
        # deleting an engagement cascades to its tests.
        self.save_without_resurrecting(self.test)
        if self.engagement_target_end_updated:
            self.save_without_resurrecting(self.test.engagement)
        logger.debug("REIMPORT_SCAN: Updating test tags")
        # Create a test import history object to record the flags sent to the importer
        # This operation will return None if the user does not have the import history
        # feature enabled
        test_import_history = self.update_import_history(
            new_findings=new_findings,
            closed_findings=closed_finding_ids,
            reactivated_findings=reactivated_findings,
            untouched_findings=untouched_findings,
        )
        # Send out som notifications to the user
        logger.debug("REIMPORT_SCAN: Generating notifications")
        # In 'async_wait' mode, block until background deduplication has finished
        # so notifications and statistics reflect the deduplicated state.
        self.wait_for_post_processing()
        updated_count = (
            len(closed_finding_ids) + len(reactivated_findings) + len(new_findings)
        )
        self.notify_scan_added(
            self.test,
            updated_count,
            new_findings=new_findings,
            findings_reactivated=reactivated_findings,
            findings_mitigated=closed_finding_ids,
            findings_untouched=untouched_findings,
        )
        # Update the test progress to reflect that the import has completed
        logger.debug("REIMPORT_SCAN: Updating Test progress")
        self.update_test_progress()
        logger.debug("REIMPORT_SCAN: Done")
        return (
            self.test,
            updated_count,
            len(new_findings),
            len(closed_finding_ids),
            len(reactivated_findings),
            len(untouched_findings),
            test_import_history,
        )

    def get_reimport_match_candidates_for_batch(
        self,
        unsaved_findings_batch: list[Finding],
    ) -> tuple[dict, dict, dict]:
        """
        Fetch candidate matches for a batch of *unsaved* findings during reimport.

        This is intentionally a separate method so downstream editions (e.g. Dojo Pro)
        can override candidate retrieval without copying the full `process_findings()`
        implementation.

        Is overridden in Pro.

        Returns:
            (candidates_by_hash, candidates_by_uid, candidates_by_key)

        """
        candidates_by_hash: dict = {}
        candidates_by_uid: dict = {}
        candidates_by_key: dict = {}

        if self.deduplication_algorithm == "hash_code":
            candidates_by_hash = find_candidates_for_deduplication_hash(
                self.test,
                unsaved_findings_batch,
                mode="reimport",
            )
        elif self.deduplication_algorithm == "unique_id_from_tool":
            candidates_by_uid = find_candidates_for_deduplication_unique_id(
                self.test,
                unsaved_findings_batch,
                mode="reimport",
            )
        elif self.deduplication_algorithm == "unique_id_from_tool_or_hash_code":
            candidates_by_uid, candidates_by_hash = find_candidates_for_deduplication_uid_or_hash(
                self.test,
                unsaved_findings_batch,
                mode="reimport",
            )
        elif self.deduplication_algorithm == "legacy":
            candidates_by_key = find_candidates_for_reimport_legacy(self.test, unsaved_findings_batch)

        return candidates_by_hash, candidates_by_uid, candidates_by_key

    def add_new_finding_to_candidates(
        self,
        finding: Finding,
        candidates_by_hash: dict,
        candidates_by_uid: dict,
        candidates_by_key: dict,
    ) -> None:
        """
        Add a newly created finding to candidate dictionaries for subsequent findings in the same batch.

        This allows duplicates within the same scan report to be detected even when they're processed
        in the same batch. When a new finding is created (no match found), it is added to the candidate
        dictionaries so that subsequent findings in the same batch can match against it.

        Is overriden in Pro

        Args:
            finding: The newly created finding to add to candidates
            candidates_by_hash: Dictionary mapping hash_code to list of findings (modified in-place)
            candidates_by_uid: Dictionary mapping unique_id_from_tool to list of findings (modified in-place)
            candidates_by_key: Dictionary mapping (title_lower, severity) to list of findings (modified in-place)

        """
        if not finding:
            return

        if finding.hash_code:
            candidates_by_hash.setdefault(finding.hash_code, []).append(finding)
            deduplicationLogger.debug(
                f"Added finding {finding.id} (hash_code: {finding.hash_code}) to candidates for next findings in this report",
            )
        if finding.unique_id_from_tool:
            candidates_by_uid.setdefault(finding.unique_id_from_tool, []).append(finding)
            deduplicationLogger.debug(
                f"Added finding {finding.id} (unique_id_from_tool: {finding.unique_id_from_tool}) to candidates for next findings in this report",
            )
        if finding.title:
            legacy_key = (finding.title.lower(), finding.severity)
            candidates_by_key.setdefault(legacy_key, []).append(finding)
            deduplicationLogger.debug(
                f"Added finding {finding.id} (title: {finding.title}, severity: {finding.severity}) to candidates for next findings in this report",
            )

    def process_findings(
        self,
        parsed_findings: list[Finding],
        **kwargs: dict,
    ) -> tuple[list[Finding], list[Finding], list[Finding], list[Finding]]:
        """
        Saves findings in memory that were parsed from the scan report into the database.
        This process involves first saving associated objects such as endpoints/locations, files,
        vulnerability IDs, and request response pairs. Once all that has been completed,
        the finding may be appended to a new or existing group based upon user selection
        at import time
        """
        # Whole hot loop runs under `batch_mode()`: per-row inheritance signals
        # for the findings/endpoints/locations created below are suppressed.
        # Inheritance is then applied in bulk per-batch (right before
        # `post_process_findings_batch` dispatch) so rules/dedup see inherited
        # tags on `finding.tags`.
        with tag_inheritance.suppress_tag_inheritance():
            try:
                return self._process_findings_internal(parsed_findings, **kwargs)
            except BaseException:
                # The findings reactivated before the failure keep their reactivation, as
                # they did when each note was written with its finding: write their notes too.
                self._flush_reactivation_notes_after_failure()
                raise

    def get_original_findings(self):
        """
        Queryset of findings already in the test that "old finding" bookkeeping runs over.

        Only findings with the same service value (or None) are candidates: even though the
        service value is part of the hash_code calculation, closing must never touch findings
        with a different service value.
        https://github.com/DefectDojo/django-DefectDojo/issues/12754

        This is intentionally a separate method (like get_reimport_match_candidates_for_batch)
        so downstream editions can override it without copying the full process_findings()
        implementation: _process_findings_internal materializes this queryset solely to compute
        to_mitigate/untouched, so an importer that defers close-old bookkeeping to its own
        sync-wide pass (e.g. Dojo Pro's batched chunk imports) can return Finding.objects.none()
        to keep a batch's memory bounded by the batch instead of by the whole test.
        """
        if self.service is not None:
            return self.test.finding_set.all().filter(service=self.service)
        return self.test.finding_set.all().filter(Q(service__isnull=True) | Q(service__exact=""))

    def _process_findings_internal(
        self,
        parsed_findings: list[Finding],
        **kwargs: dict,
    ) -> tuple[list[int], list[int], set[int], set[int]]:
        self.deduplication_algorithm = self.determine_deduplication_algorithm()
        original_findings = self.get_original_findings()

        if logger.isEnabledFor(logging.DEBUG):
            # Guarded twice over: rendering .query raises EmptyResultSet for a none() queryset
            # (a legitimate get_original_findings() override), and the original_items render
            # used to build (id, hash) tuples for every finding already in the test — millions
            # on a large test — even when DEBUG logging is off, because f-strings always evaluate.
            with contextlib.suppress(EmptyResultSet):
                logger.debug(f"original_findings_qyer: {original_findings.query}")
        # Ids, not instances (M1): a 25M-finding reimport used to keep every original,
        # new, reactivated and unchanged Finding *instance* alive in memory for the whole
        # run, purely so notify_scan_added() and update_import_history() could read a few
        # scalar fields off them at the very end. self.to_mitigate/untouched below are
        # plain id-set arithmetic either way; the only consumers that ever needed real
        # rows (close_old_findings, process_groups_for_all_findings) now requery
        # deliberately, in bounded chunks, at the point they need them.
        self.original_items = set(original_findings.values_list("id", flat=True))
        if logger.isEnabledFor(logging.DEBUG):
            logger.debug(f"original_items: {sorted(self.original_items)}")
        self.new_items = []
        self.reactivated_items = []
        self.unchanged_items = []
        # Findings process_matched_active_finding closed inline (report re-marked a
        # matched, previously-active finding as mitigated/risk-accepted/false-p/out-of-
        # scope) rather than via close_old_findings(). Neither reactivated nor unchanged,
        # so to_mitigate's arithmetic below still includes their ids -- but
        # _hydrate_findings_for_close_old() leaves them out, so close_old_findings() does not
        # close them a second time (a risk-accepted, false-positive or out-of-scope one is not
        # mitigated, and closing it again would remove its risk acceptance and add a second
        # note) and never reports them as closed either. Tracked here so process_scan() can
        # still count them for update_import_history()/notify_scan_added().
        self.actively_closed_matches: list[int] = []
        self.group_names_to_findings_dict = {}
        # group name -> {name a reimport gave the same group from the raw title: None}
        self.legacy_group_names = {}
        # New findings queued by process_finding_that_was_not_matched, drained (persisted
        # via persist_new_findings, then post-processed) once per matching batch -- see
        # _drain_pending_new_findings.
        self._pending_new_findings: list[tuple[Finding, Finding, bool]] = []
        # Notes for the findings process_matched_mitigated_finding reactivated, by note text,
        # written once per matching batch -- see _flush_reactivation_notes.
        self._pending_reactivation_notes: dict[str, list[Finding]] = {}
        # The findings process_matched_mitigated_finding reactivated, with their columns as loaded,
        # written once per matching batch -- see _flush_reactivation_writes.
        self._pending_reactivation_writes: dict[int, tuple[Finding, dict]] = {}

        logger.debug(f"starting reimport of {len(parsed_findings) if parsed_findings else 0} items.")
        logger.debug("STEP 1: looping over findings from the reimported report and trying to match them to existing findings")
        deduplicationLogger.debug(f"Algorithm used for matching new findings to existing findings: {self.deduplication_algorithm}")

        # Pre-sanitize and filter by minimum severity to avoid loop control pitfalls.
        # Findings are also fully prepared here (test/service/hash_code) so they can be
        # sorted by a stable content key below — this makes the "which duplicate becomes
        # the surviving finding" decision deterministic regardless of the order the
        # scanner emitted its findings (intra-report duplicates are matched to whichever
        # is created first; see add_new_finding_to_candidates).
        cleaned_findings = []
        for raw_finding in parsed_findings or []:
            sanitized = self.sanitize_severity(raw_finding)
            if Finding.SEVERITIES[sanitized.severity] > Finding.SEVERITIES[self.minimum_severity]:
                logger.debug(
                    "skipping finding due to minimum severity filter (finding=%s severity=%s min=%s)",
                    getattr(sanitized, "title", "<no-title>"),
                    sanitized.severity,
                    self.minimum_severity,
                )
                continue
            # Some parsers provide "mitigated" field but do not set timezone (because they are probably not available in the report)
            # Finding.mitigated is DateTimeField and it requires timezone
            if sanitized.mitigated and not sanitized.mitigated.tzinfo:
                sanitized.mitigated = sanitized.mitigated.replace(tzinfo=self.now.tzinfo)
            # Override the test if needed
            if not hasattr(sanitized, "test"):
                sanitized.test = self.test
            # Set the service supplied at import time
            if self.service is not None:
                sanitized.service = self.service
            self.location_handler.clean_unsaved(sanitized)
            # Drop non-string vulnerability ids before hashing so reimport hashes the
            # same sanitized list the importer does (the importer sanitizes via
            # process_cve before computing the hash). Otherwise a non-string id is
            # str()-ed into the reimport hash only (Finding.get_vulnerability_ids), which
            # produces a duplicate finding on every reimport for scanners that hash on
            # vulnerability_ids.
            self.sanitize_vulnerability_ids(sanitized)
            # Calculate the hash code to be used to identify duplicates
            sanitized.hash_code = self.calculate_unsaved_finding_hash_code(sanitized)
            deduplicationLogger.debug(f"unsaved finding's hash_code: {sanitized.hash_code}")
            cleaned_findings.append(sanitized)

        # Sort by the stable content key so intra-report duplicate resolution is
        # independent of the scanner's export order. Unsaved findings have no id, so
        # the id tiebreak is inert here and byte-identical findings keep their relative
        # (immaterial) order via Python's stable sort.
        cleaned_findings.sort(key=deduplication_ordering_key)
        # The report is consumed from here on, so each batch's findings can be freed once that
        # batch is matched and post-processed instead of living until the run ends: emptied in
        # place, because process_scan() and every override of process_findings() above this
        # frame hold the same list. Nothing reads it after process_findings() returns.
        if isinstance(parsed_findings, list):
            parsed_findings.clear()

        # Each entry carries the finding's own push_to_jira flag: grouped findings are pushed to
        # JIRA as a group, so their individual push is suppressed while ungrouped findings in the
        # same batch must still be pushed. The batch is partitioned by flag at dispatch time
        # instead of applying one finding's flag to the whole batch.
        #
        # The finding is held rather than its id, and the id is read at dispatch time below.
        # Nothing between the append and the dispatch needs the id, and deferring the read
        # keeps this loop body free of direct primary-key reads -- one less obstacle for an
        # importer that buffers inserts and writes them at batch boundaries, in the same
        # spirit as get_original_findings and get_reimport_match_candidates_for_batch, which
        # exist so downstream editions need not copy this method. (Not the only obstacle:
        # the batch-boundary block below persists locations and applies tags, which also
        # require written rows, before the ids are read.)
        batch_findings_to_dispatch: list[tuple[Finding, bool]] = []
        batch_findings: list[Finding] = []
        # Findings that were newly created (else branch below) — pass these to
        # `apply_inherited_tags_for_findings` instead of `batch_findings` so
        # matched/existing findings (which already have correct inherited tags)
        # don't trigger a redundant through-table read on no-change reimports.
        new_findings_in_batch: list[Finding] = []
        findings_with_parser_tags: list[tuple] = []
        # Batch size for deduplication/post-processing (only new findings)
        dedupe_batch_max_size = getattr(settings, "IMPORT_REIMPORT_DEDUPE_BATCH_SIZE", 1000)
        # Batch size for candidate matching (all findings, before matching)
        match_batch_max_size = getattr(settings, "IMPORT_REIMPORT_MATCH_BATCH_SIZE", 1000)

        # Process findings in batches to enable batch candidate fetching
        # This avoids the 1+N query problem by fetching all candidates for a batch at once
        for batch_start in range(0, len(cleaned_findings), match_batch_max_size):
            batch_end = min(batch_start + match_batch_max_size, len(cleaned_findings))
            unsaved_findings_batch = cleaned_findings[batch_start:batch_end]
            # This batch holds its findings now; the run-long list lets go of them (see the clear above).
            cleaned_findings[batch_start:batch_end] = [None] * (batch_end - batch_start)

            logger.debug(f"Processing reimport batch {batch_start}-{batch_end} of {len(cleaned_findings)} findings")

            # Findings are already prepared (test/service/hash_code) and globally sorted above.

            # Fetch all candidates for this batch at once (batch candidate finding)
            candidates_by_hash, candidates_by_uid, candidates_by_key = self.get_reimport_match_candidates_for_batch(
                unsaved_findings_batch,
            )
            # A new batch brings fresh candidate instances: start their location memo over.
            self._candidate_location_keys = {}

            # Process each finding in the batch using pre-fetched candidates
            for unsaved_finding in unsaved_findings_batch:
                # Match any findings to this new one coming in using pre-fetched candidates
                matched_findings = self.match_finding_to_candidate_reimport(
                    unsaved_finding,
                    candidates_by_hash=candidates_by_hash,
                    candidates_by_uid=candidates_by_uid,
                    candidates_by_key=candidates_by_key,
                )
                matched_findings = self.order_reimport_candidates(unsaved_finding, matched_findings)
                deduplicationLogger.debug(f"found {len(matched_findings)} findings matching with current new finding")
                # Determine how to proceed based on whether matches were found or not
                if matched_findings:
                    existing_finding = matched_findings[0]
                    if existing_finding.pk is None:
                        # existing_finding is a same-report duplicate this same matching
                        # batch queued earlier (add_new_finding_to_candidates) and hasn't
                        # drained yet. Persist and post-process it now -- process_matched_finding
                        # and finding_post_processing below both require a real primary key.
                        self._finalize_specific_pending_new_finding(
                            existing_finding,
                            batch_findings_to_dispatch,
                            batch_findings,
                            new_findings_in_batch,
                            findings_with_parser_tags,
                        )
                    finding, force_continue = self.process_matched_finding(
                        unsaved_finding,
                        existing_finding,
                    )
                    # Findings that have already exist cannot be moved to into a group
                    finding_will_be_grouped = False
                    # Determine if we should skip the rest of the loop
                    if force_continue:
                        continue
                    # Update endpoints on the existing finding with those on the new finding
                    if finding.dynamic_finding:
                        logger.debug(
                            "Re-import found an existing dynamic finding for this new "
                            "finding. Checking the status of locations/endpoints",
                        )
                        self.location_handler.update_status(
                            existing_finding,
                            unsaved_finding,
                            self.user,
                        )
                    # Matched findings already have a primary key: process and dispatch
                    # immediately, exactly as before.
                    #
                    # Post-processing batches (deduplication, rules, etc.) are separate from matching batches.
                    # In reimport scenarios, typically most findings match existing ones, so this check
                    # crossing dedupe_batch_max_size is normally driven by matched findings, not new ones.
                    # New findings are queued (see the else branch) and drained once per matching batch
                    # instead -- see _drain_pending_new_findings.
                    finding = self.finding_post_processing(
                        finding,
                        unsaved_finding,
                        is_matched_finding=True,
                        tag_accumulator=findings_with_parser_tags,
                    )
                    push_to_jira = self.push_to_jira and ((not self.findings_groups_enabled or not self.group_by) or not finding_will_be_grouped)
                    batch_findings_to_dispatch.append((finding, push_to_jira))
                    batch_findings.append(finding)
                    if len(batch_findings_to_dispatch) >= dedupe_batch_max_size:
                        self._flush_post_processing_batch(
                            batch_findings_to_dispatch,
                            batch_findings,
                            new_findings_in_batch,
                            findings_with_parser_tags,
                            **kwargs,
                        )
                else:
                    finding, finding_will_be_grouped = self.process_finding_that_was_not_matched(unsaved_finding)

                    # Add newly created finding to candidates for subsequent findings in this
                    # batch. finding has no primary key yet -- match_finding_to_candidate_reimport
                    # and add_new_finding_to_candidates are written to tolerate that.
                    self.add_new_finding_to_candidates(
                        finding,
                        candidates_by_hash,
                        candidates_by_uid,
                        candidates_by_key,
                    )
                    if finding:
                        # Deferred: finding_post_processing() (vulnerability-id/CWE
                        # reconciliation, file attachment) needs a real primary key, which
                        # persist_new_findings() only assigns once this matching batch
                        # finishes -- see _drain_pending_new_findings.
                        self._pending_new_findings.append((finding, unsaved_finding, finding_will_be_grouped))

            self._write_batch_reactivations(batch_findings_to_dispatch, batch_findings)
            self._flush_reactivation_notes()
            # Persist this matching batch's new findings (bulk, via persist_new_findings) and
            # run their post-processing before the NEXT matching batch's
            # get_reimport_match_candidates_for_batch() queries the database -- otherwise a
            # same-report duplicate created in this batch would still be unsaved and invisible
            # to that fresh query.
            self._drain_pending_new_findings(
                batch_findings_to_dispatch,
                batch_findings,
                new_findings_in_batch,
                findings_with_parser_tags,
            )
            if len(batch_findings_to_dispatch) >= dedupe_batch_max_size:
                self._flush_post_processing_batch(
                    batch_findings_to_dispatch,
                    batch_findings,
                    new_findings_in_batch,
                    findings_with_parser_tags,
                    **kwargs,
                )

        # A final drain instead of an is_final flag inside the loop. The matched branch's
        # force_continue skips the rest of the loop body, so a report whose last sorted
        # finding took that path never reached the old in-loop is_final flush -- everything
        # appended since the previous size-triggered flush was silently dropped: no
        # deduplication, rules, issue updater or JIRA dispatch, and no parser or inherited
        # tags for those findings. Draining here runs exactly once however the last
        # iteration ended. It is deliberately unconditional: matched findings can accumulate
        # location status updates without appending anything to dispatch, and every step is
        # a no-op on empty state (close_old_findings already calls persist() the same way).
        self._flush_post_processing_batch(
            batch_findings_to_dispatch,
            batch_findings,
            new_findings_in_batch,
            findings_with_parser_tags,
            **kwargs,
        )

        # No chord: tasks are dispatched immediately above per batch

        self.to_mitigate = (set(self.original_items) - set(self.reactivated_items) - set(self.unchanged_items))
        # due to #3958 we can have duplicates inside the same report
        # this could mean that a new finding is created and right after
        # that it is detected as the 'matched existing finding' for a
        # following finding in the same report
        # this means untouched can have this finding inside it,
        # while it is in fact a new finding. So we subtract new_items
        self.untouched = set(self.unchanged_items) - set(self.to_mitigate) - set(self.new_items) - set(self.reactivated_items)
        # Process groups
        self.process_groups_for_all_findings(**kwargs)

        # Note: All chord batching is now handled within the loop above

        # Synchronous tasks were already executed during processing, just calculate grade
        perform_product_grading(self.test.engagement.product)

        return self.new_items, self.reactivated_items, self.to_mitigate, self.untouched

    def _finalize_pending_new_finding(
        self,
        finding: Finding,
        unsaved_finding: Finding,
        batch_findings_to_dispatch: list[tuple[Finding, bool]],
        batch_findings: list[Finding],
        new_findings_in_batch: list[Finding],
        findings_with_parser_tags: list[tuple],
        *,
        finding_will_be_grouped: bool,
    ) -> None:
        """
        Queue one now-prepared new finding for post-processing and dispatch.

        `finding` is NOT guaranteed to have a primary key yet: persist_new_findings() has
        run on it, but a downstream edition is allowed to override persist_new_finding()
        to defer the actual write to its own batch boundary (see that method's docstring).
        new_items is therefore populated later, from new_findings_in_batch, once
        _flush_post_processing_batch() has flushed any such buffer and every finding in
        the batch is guaranteed to have a real id -- not here, while it may still be None.
        Shared by _drain_pending_new_findings (the normal per-matching-batch case) and
        _finalize_specific_pending_new_finding (the on-demand case: a later finding in
        this report just matched against this one while it was still pending).
        """
        new_findings_in_batch.append(finding)
        finding = self.finding_post_processing(
            finding,
            unsaved_finding,
            is_matched_finding=False,
            tag_accumulator=findings_with_parser_tags,
        )
        push_to_jira = self.push_to_jira and ((not self.findings_groups_enabled or not self.group_by) or not finding_will_be_grouped)
        batch_findings_to_dispatch.append((finding, push_to_jira))
        batch_findings.append(finding)

    def _finalize_specific_pending_new_finding(
        self,
        existing_finding: Finding,
        batch_findings_to_dispatch: list[tuple[Finding, bool]],
        batch_findings: list[Finding],
        new_findings_in_batch: list[Finding],
        findings_with_parser_tags: list[tuple],
    ) -> None:
        """
        Persist and post-process one specific still-pending new finding immediately,
        out of its normal per-matching-batch drain order.

        Called when a later finding in this report matches `existing_finding` while it
        is still sitting in `_pending_new_findings` (a same-report duplicate queued by
        add_new_finding_to_candidates earlier in this same matching batch, per issue
        #3958): process_matched_finding and finding_post_processing both need a real
        primary key for `existing_finding` right now, not whenever this batch happens to
        drain -- see process_matched_active_finding's `.save_no_options()`/`.notes.add()`
        calls and finding_post_processing's CWE/vulnerability-id reconciliation.
        """
        for index, (finding, unsaved_finding, finding_will_be_grouped) in enumerate(self._pending_new_findings):
            if finding is existing_finding:
                del self._pending_new_findings[index]
                (saved_finding,) = self.persist_new_findings([finding])
                self._finalize_pending_new_finding(
                    saved_finding,
                    unsaved_finding,
                    batch_findings_to_dispatch,
                    batch_findings,
                    new_findings_in_batch,
                    findings_with_parser_tags,
                    finding_will_be_grouped=finding_will_be_grouped,
                )
                return

    def _drain_pending_new_findings(
        self,
        batch_findings_to_dispatch: list[tuple[Finding, bool]],
        batch_findings: list[Finding],
        new_findings_in_batch: list[Finding],
        findings_with_parser_tags: list[tuple],
    ) -> None:
        """
        Persist this matching batch's queued new findings and run their post-processing.

        Called once per matching batch -- not per finding (like matched findings get,
        since they already have a primary key) and not at the larger dedupe-batch boundary
        (like the dispatch flush) -- because get_reimport_match_candidates_for_batch()'s
        database query for the NEXT matching batch would not find a same-report duplicate
        created here while it is still unsaved. finding_post_processing() itself tolerates
        an unsaved instance (see the finding.pk guard before its CVE save), which is what
        lets a downstream edition defer the write further still, via persist_new_finding()
        or persist_new_findings() -- but the candidate query has no such tolerance, so the
        stock path saves eagerly here regardless.

        A finding matched against earlier in this same batch (see
        _finalize_specific_pending_new_finding) is already gone from
        `_pending_new_findings` by the time this runs.
        """
        if not self._pending_new_findings:
            return
        pending, self._pending_new_findings = self._pending_new_findings, []
        prepared_findings = [finding for finding, _unsaved_finding, _grouped in pending]
        saved_findings = self.persist_new_findings(prepared_findings)
        for (_finding, unsaved_finding, finding_will_be_grouped), saved_finding in zip(pending, saved_findings, strict=True):
            self._finalize_pending_new_finding(
                saved_finding,
                unsaved_finding,
                batch_findings_to_dispatch,
                batch_findings,
                new_findings_in_batch,
                findings_with_parser_tags,
                finding_will_be_grouped=finding_will_be_grouped,
            )

    def _flush_post_processing_batch(
        self,
        batch_findings_to_dispatch: list[tuple[Finding, bool]],
        batch_findings: list[Finding],
        new_findings_in_batch: list[Finding],
        findings_with_parser_tags: list[tuple],
        **kwargs: dict,
    ) -> None:
        """
        Persist and dispatch everything accumulated for one post-processing batch, then
        clear the accumulators (the passed-in lists are mutated in place).

        Called from the processing loop each time the batch reaches
        IMPORT_REIMPORT_DEDUPE_BATCH_SIZE, and once after the loop as an unconditional
        drain, so a report whose final finding never reached the in-loop check (the
        matched branch's force_continue, or a falsy finding) still gets its tail
        deduplicated, tagged and dispatched. Every step is safe on empty state, which is
        what makes the unconditional drain call cheap.
        """
        # Post-processing reads the batch's findings back: write its reactivations first.
        self._write_batch_reactivations(batch_findings_to_dispatch, batch_findings)
        self.location_handler.persist()
        # Saved candidates may hold new locations now: read them again (_candidate_location_match_keys).
        self._candidate_location_keys = {}
        self.flush_vulnerability_ids()
        self.flush_burp_request_response()
        # Apply parser-supplied tags for this batch before post-processing starts,
        # so rules/deduplication tasks see the tags already on the findings.
        bulk_apply_parser_tags(findings_with_parser_tags)
        findings_with_parser_tags.clear()
        # Apply import-time tags before post-processing so rules/deduplication see them.
        self.apply_import_tags_for_batch(batch_findings)
        # Apply inherited Product tags to NEWLY CREATED findings only
        # (and their endpoints/locations) BEFORE post_process_findings_batch
        # dispatches, so rules/dedup see inherited tags on .tags.
        # Matched/existing findings already have inheritance applied from
        # their original creation; re-running it on no-change reimports
        # would be ~8 wasted queries per batch.
        apply_inherited_tags_for_findings(new_findings_in_batch)
        # Read here, not when each finding was queued: a downstream edition's
        # persist_new_finding() may have deferred the actual write to this flush (see
        # _finalize_pending_new_finding), so this is the first point every finding in
        # new_findings_in_batch is guaranteed to have a real id.
        self.new_items.extend(finding.id for finding in new_findings_in_batch)
        new_findings_in_batch.clear()
        batch_findings.clear()
        # Partition the batch by each finding's own push_to_jira flag so one
        # finding's grouping state is not applied to the whole batch. Uniform
        # batches (grouping disabled, or push_to_jira off) stay a single dispatch.
        finding_ids_by_push: dict[bool, list[int]] = {}
        for dispatch_finding, finding_push_to_jira in batch_findings_to_dispatch:
            finding_ids_by_push.setdefault(finding_push_to_jira, []).append(dispatch_finding.id)
        batch_findings_to_dispatch.clear()
        for push_to_jira_batch, finding_ids_batch in finding_ids_by_push.items():
            result = dojo_dispatch_task(
                finding_helper.post_process_findings_batch,
                finding_ids_batch,
                dedupe_option=True,
                rules_option=True,
                product_grading_option=True,
                issue_updater_option=True,
                push_to_jira=push_to_jira_batch,
                jira_instance_id=getattr(self.jira_instance, "id", None),
                # 'async_wait' joins on this dispatch via AsyncResult.get(), so its
                # result must be stored despite the global CELERY_TASK_IGNORE_RESULT.
                **({"ignore_result": False} if self.deduplication_execution_mode == DEDUPLICATION_EXECUTION_MODE_ASYNC_WAIT else {}),
                **self.post_processing_dispatch_kwargs(**kwargs),
            )
            if self.deduplication_execution_mode == DEDUPLICATION_EXECUTION_MODE_ASYNC_WAIT:
                self.record_post_processing_result(result)

    def _hydrate_findings_for_close_old(self, finding_ids: set[int]) -> list[Finding]:
        """
        Fetch real Finding instances for close_old_findings() (M1).

        process_findings() tracks the to-mitigate set as ids, not instances, but
        close_old_findings() mutates and .save()s each one and reads .finding_group --
        it needs real rows, not a `.only()` slice. Chunked the same way
        _sync_close_old_finding_status_fields() chunks its own refresh query, so a
        25M-finding reimport never materializes more than one chunk's worth at a time.

        finding_group is a @cached_property (self.finding_group_set.all().first()),
        not a real FK, so it is prefetched rather than select_related'd.

        Every id here came from get_original_findings(), scoped to self.test -- so rather
        than select_related("test__...") copying the parent chain onto each row, each
        finding shares self.test the same way reimport matching's candidates do (see
        ProReImporter._reimport_hash_candidate_index's "share self.test" comment): one
        instance for the whole run instead of one lazy-loaded copy per finding closed.

        A finding that is already closed (mitigated set and is_mitigated) is not loaded:
        close_old_findings() leaves it as it is, and on a test whose findings are nearly all
        closed it is nearly all of the to-mitigate set, so loading it kept every closed finding
        of the test in memory at once. Its id goes to self.already_closed_to_mitigate instead,
        which close_old_findings() reads for the one thing it still did with such a finding:
        pushing its finding group to JIRA.
        """
        self.already_closed_to_mitigate = []
        if not finding_ids:
            return []
        # A finding this run closed inline (process_matched_active_finding) is closed already, the
        # same as one that was mitigated before the run, even when it is not mitigated (risk
        # accepted, false positive, out of scope): it is not loaded either.
        closed_inline = set(getattr(self, "actively_closed_matches", None) or [])
        findings: list[Finding] = []
        candidates = [finding_id for finding_id in finding_ids if finding_id not in closed_inline]
        for chunk in batched(candidates, _CLOSE_OLD_FINDINGS_STATUS_FIELDS_CHUNK, strict=False):
            # jira_issue and the group's are read for every finding to decide the JIRA push
            for finding in (
                Finding.objects.filter(id__in=chunk)
                .filter(Q(mitigated__isnull=True) | Q(is_mitigated=False))
                .select_related("jira_issue")
                .prefetch_related("finding_group_set__jira_issue")
            ):
                finding.test = self.test
                findings.append(finding)
        # Ids only: the ones not loaded above, deleted ones included. A deleted finding has no
        # finding group, so reading the groups through these ids drops it the way the
        # status refresh drops a loaded one.
        loaded = {finding.id for finding in findings}
        self.already_closed_to_mitigate = [finding_id for finding_id in finding_ids if finding_id not in loaded]
        return findings

    def _finding_groups_of(self, finding_ids: list[int]) -> set[Finding_Group]:
        """The finding group of each of these findings, read without loading the findings."""
        groups: set[Finding_Group] = set()
        for chunk in batched(finding_ids, _CLOSE_OLD_FINDINGS_STATUS_FIELDS_CHUNK, strict=False):
            groups.update(
                Finding_Group.objects.filter(findings__in=Finding.objects.filter(id__in=chunk))
                .select_related("jira_issue")
                .distinct(),
            )
        return groups

    def _sync_close_old_finding_status_fields(self, findings: list[Finding]) -> list[Finding]:
        """
        Refresh false_p, risk_accepted, and out_of_scope from the DB for each finding.

        These can change during reimport (e.g. false positive) while the in-memory instances
        are stale. Per-finding refresh_from_db in close_old_findings was added in
        https://github.com/DefectDojo/django-DefectDojo/pull/12291. A naive refresh per
        finding issues one SELECT each; we batch one query per chunk of primary keys instead.

        Returns only the findings that still exist in the database. A candidate collected
        earlier in the reimport can be gone by the time we get here (a concurrent delete of
        findings, for example): there is no row to refresh, and such a finding must not be
        closed either, because saving it would re-insert the deleted row.

        That existence check deliberately does not go through finding_helper.deleted_finding_ids
        like the other callers holding finding references across a delete window. A missing
        row is already the absence of a row in the refresh this method has to do anyway, so
        asking the shared helper would buy consistency with a second round trip per chunk.

        This really should be fixed differently, but for now we at least optimize it to be done in bulk.
        """
        # An unsaved finding has no row to refresh from and nothing to close.
        findings_with_pk = [f for f in findings if f.pk is not None]

        surviving_findings: list[Finding] = []
        for chunk in batched(findings_with_pk, _CLOSE_OLD_FINDINGS_STATUS_FIELDS_CHUNK, strict=False):
            ids = [f.pk for f in chunk]
            fresh_by_id = {
                row["id"]: row
                for row in Finding.objects.filter(pk__in=ids).values(
                    "id",
                    "false_p",
                    "risk_accepted",
                    "out_of_scope",
                )
            }
            for finding in chunk:
                row = fresh_by_id.get(finding.pk)
                if row is None:
                    # Deleted after the close old findings candidates were collected
                    logger.debug("REIMPORT_SCAN: skipping finding %s, it no longer exists", finding.pk)
                    continue
                finding.false_p = row["false_p"]
                finding.risk_accepted = row["risk_accepted"]
                finding.out_of_scope = row["out_of_scope"]
                surviving_findings.append(finding)

        return surviving_findings

    def close_old_findings(
        self,
        findings: list[Finding],
        **kwargs: dict,
    ) -> list[Finding]:
        """
        Updates the status of findings that were detected as "old" by the reimport
        process findings methods

        The already-closed findings _hydrate_findings_for_close_old() left out are still
        here as ids (self.already_closed_to_mitigate): there is nothing to close on them, but
        their finding groups are pushed to JIRA with the rest, as they were when every
        to-mitigate finding was loaded. A subclass that drops findings from ``findings``
        before calling this drops their ids from that list too.
        """
        already_closed_ids = getattr(self, "already_closed_to_mitigate", None) or []
        # Read once: the next reimport through this instance hydrates its own
        self.already_closed_to_mitigate = []
        # First check if close old findings is desired
        if self.close_old_findings_toggle is False:
            return []
        logger.debug("REIMPORT_SCAN: Closing findings no longer present in scan report")
        # Get any status changes that could have occurred earlier in the process
        # for special statuses only.
        # An example of such is a finding being reported as false positive, and
        # reimport makes this change in the database. However, the findings here
        # are calculated based from the original values before the reimport, so
        # any updates made during reimport are discarded without first getting the
        # state of the finding as it stands at this moment (django-DefectDojo #12291).
        # This also drops any candidate whose row was deleted in the meantime.
        findings = self._sync_close_old_finding_status_fields(findings)
        # Ensure the finding is not already closed
        mitigated_findings = [finding for finding in findings if not finding.mitigated or not finding.is_mitigated]
        logger.debug("mitigating %i findings", len(mitigated_findings))
        self.mitigate_findings(
            mitigated_findings,
            f"Mitigated by {self.test.test_type} re-upload.",
            finding_groups_enabled=self.findings_groups_enabled,
            product_grading_option=False,
        )
        # Persist any accumulated location/endpoint status changes
        self.location_handler.persist()
        self.flush_vulnerability_ids()
        self.flush_burp_request_response()
        # push finding groups to jira since we only only want to push whole groups
        # We dont check if the finding jira sync is applicable quite yet until we can get in the loop
        # but this is a way to at least make it that far
        if self.findings_groups_enabled and (self.push_to_jira or getattr(self.jira_instance, "finding_jira_sync", False)):
            finding_groups = {finding.finding_group for finding in findings if finding.finding_group is not None}
            finding_groups |= self._finding_groups_of(already_closed_ids)
            for finding_group in finding_groups:
                # Check the push_to_jira flag again to potentially shorty circuit without checking for existing findings
                if self.push_to_jira or jira_services.is_keep_in_sync(finding_group, prefetched_jira_instance=self.jira_instance):
                    jira_services.push(finding_group)
        # Calculate grade once after all findings have been closed
        if mitigated_findings:
            perform_product_grading(self.test.engagement.product)

        return mitigated_findings

    def parse_findings_static_test_type(
        self,
        scan: TemporaryUploadedFile,
        parser: Parser,
    ) -> list[Finding]:
        """
        Parses the findings from file and assigns them to the test
        that was supplied
        """
        logger.debug("REIMPORT_SCAN: Parse findings")
        # Use the parent method for the rest of this
        return super().parse_findings_static_test_type(scan, parser)

    def parse_findings_dynamic_test_type(
        self,
        scan: TemporaryUploadedFile,
        parser: Parser,
    ) -> list[Finding]:
        """
        Uses the parser to fetch any tests that may have been created
        by the API based parser, aggregates all findings from each test
        into a single test, and then renames the test is applicable
        """
        logger.debug("REIMPORT_SCAN parser v2: Create parse findings")
        return super().parse_findings_dynamic_test_type(scan, parser)

    @staticmethod
    def _carries_suppression_of(unsaved_finding: Finding, existing_finding: Finding) -> bool:
        """Whether the incoming finding reports the same false-positive / out-of-scope / risk-accepted state."""
        return (
            (existing_finding.false_p and unsaved_finding.false_p)
            or (existing_finding.out_of_scope and unsaved_finding.out_of_scope)
            or (existing_finding.risk_accepted and unsaved_finding.risk_accepted)
        )

    def order_reimport_candidates(
        self,
        unsaved_finding: Finding,
        matched_findings: list[Finding],
    ) -> list[Finding]:
        """
        Filter and order the findings that share a matching key with an incoming finding, by where it was reported.

        Matching keys often leave the location out (many network scanners hash only title,
        severity and vulnerability ids), so the same issue reported on several hosts shares one key.
        Taking the first candidate then folds every host into whichever finding has the lowest id:

        * A false-positive, out-of-scope or risk-accepted candidate is skipped when it does not
          already cover every location the incoming finding reports, unless the incoming finding
          carries the same status. Matching into it would put a newly reported host under a
          decision someone made about other hosts, and that host's issue would never be shown.
          With no candidate left, the incoming finding is created as a new finding.
        * Among the rest, a candidate that already covers the incoming locations comes first, so
          each host's finding keeps matching itself. The order is otherwise unchanged.

        Findings that report no location are returned as they are.
        """
        if not matched_findings:
            return matched_findings
        if not (getattr(unsaved_finding, "unsaved_locations", None) or getattr(unsaved_finding, "unsaved_endpoints", None)):
            return matched_findings
        incoming_keys = location_match_keys(unsaved_finding)

        def match_keys(finding):
            return incoming_keys if finding is unsaved_finding else self._candidate_location_match_keys(finding)

        covered = {
            id(candidate): locations_covered(unsaved_finding, candidate, match_keys=match_keys)
            for candidate in matched_findings
        }
        kept = [
            candidate
            for candidate in matched_findings
            if covered[id(candidate)]
            or not (candidate.false_p or candidate.out_of_scope or candidate.risk_accepted)
            or self._carries_suppression_of(unsaved_finding, candidate)
        ]
        if len(kept) < len(matched_findings):
            deduplicationLogger.debug(
                "reimport: skipped %d suppressed candidate(s) that do not cover the locations of incoming finding %s",
                len(matched_findings) - len(kept),
                unsaved_finding.title,
            )
        # Stable sort: covering candidates first, original order otherwise.
        return sorted(kept, key=lambda candidate: not covered[id(candidate)])

    def _candidate_location_match_keys(self, candidate: Finding) -> frozenset:
        """
        ``location_match_keys`` of a reimport candidate, read once per candidate instead of once per incoming finding.

        Candidates that share a matching key are offered to every incoming finding with that key, so
        without the memo a report whose findings share one key (one issue on many hosts) parsed each
        candidate's locations once per incoming finding: quadratic in the report, all of it outside
        the database. A saved candidate's locations only change when the location handler persists,
        so the memo is dropped there (``_flush_post_processing_batch``) and at every matching batch.
        A candidate this report queued (no primary key yet) is read each time, as before.
        """
        if candidate.pk is None:
            return location_match_keys(candidate)
        memo = self.__dict__.setdefault("_candidate_location_keys", {})
        entry = memo.get(id(candidate))
        if entry is None or entry[0] is not candidate:
            # The candidate is kept in the entry so its id() cannot be reused by another object.
            entry = memo[id(candidate)] = (candidate, location_match_keys(candidate))
        return entry[1]

    def match_finding_to_candidate_reimport(
        self,
        unsaved_finding: Finding,
        candidates_by_hash: dict | None = None,
        candidates_by_uid: dict | None = None,
        candidates_by_key: dict | None = None,
    ) -> list[Finding]:
        """
        Matches a single new finding to existing findings using pre-fetched candidate dictionaries.
        This avoids individual database queries by using batch-fetched candidates.

        Args:
            unsaved_finding: The finding to match
            candidates_by_hash: Dictionary mapping hash_code to list of findings (for hash_code algorithm)
            candidates_by_uid: Dictionary mapping unique_id_from_tool to list of findings (for unique_id algorithms)
            candidates_by_key: Dictionary mapping (title_lower, severity) to list of findings (for legacy algorithm)

        Returns:
            List of matching findings, in a deterministic priority order: persisted existing
            findings first, ordered by ascending id, then any same-report duplicate queued
            earlier in this matching batch (which has no primary key yet -- persist_new_findings
            only assigns one once the whole batch is queued, see _drain_pending_new_findings),
            in the order it was created. Consumers key off matched_findings[0], so this order
            must not depend on which key an existing finding happened to match on.

            The single-algorithm branches (hash_code / unique_id_from_tool / legacy) already
            satisfy this by construction and are returned as-is: get_reimport_match_candidates_for_batch
            fetches existing candidates pre-sorted by id, and add_new_finding_to_candidates only
            ever appends to that same list, so "existing by id, then same-report last" holds
            without touching pk=None candidates.

            The combined unique_id_from_tool_or_hash_code branch merges two such lists (hash
            matches then uid matches), which is NOT globally id-sorted -- an existing finding
            matched by hash could otherwise outrank a lower-id existing finding matched by uid,
            silently changing which finding is reconciled vs. closed as stale. That branch
            therefore applies a pk-tolerant stable sort to restore the id-ascending order while
            still tolerating the not-yet-saved (pk=None) same-report case a plain `.id` sort
            would crash on.

        """
        deduplicationLogger.debug("matching finding for reimport using algorithm: %s", self.deduplication_algorithm)

        if self.deduplication_algorithm == "hash_code":
            if candidates_by_hash is None or unsaved_finding.hash_code is None:
                return []
            return list(candidates_by_hash.get(unsaved_finding.hash_code, []))

        if self.deduplication_algorithm == "unique_id_from_tool":
            if candidates_by_uid is None or unsaved_finding.unique_id_from_tool is None:
                return []
            return list(candidates_by_uid.get(unsaved_finding.unique_id_from_tool, []))

        if self.deduplication_algorithm == "unique_id_from_tool_or_hash_code":
            if candidates_by_hash is None and candidates_by_uid is None:
                return []

            if unsaved_finding.hash_code is None and unsaved_finding.unique_id_from_tool is None:
                return []

            # Collect matches from both hash_code and unique_id_from_tool, de-duplicated by
            # object identity rather than `.id`: a same-report candidate matched via both
            # keys has no id yet to de-duplicate on, but is still exactly one Python object
            # within this candidate-building pass, so `id()` is a safe, always-available key.
            matches_by_identity = {}

            if unsaved_finding.hash_code is not None:
                hash_matches = candidates_by_hash.get(unsaved_finding.hash_code, [])
                for match in hash_matches:
                    matches_by_identity[id(match)] = match

            if unsaved_finding.unique_id_from_tool is not None:
                uid_matches = candidates_by_uid.get(unsaved_finding.unique_id_from_tool, [])
                for match in uid_matches:
                    matches_by_identity[id(match)] = match

            # Dict insertion order here is "all hash matches, then all uid matches", which is
            # not globally id-sorted. Restore a deterministic order so matched_findings[0] is
            # stable regardless of which key matched: persisted candidates first by ascending
            # id, then any pk=None same-report duplicate last, in insertion order (sorted() is
            # stable). The `f.pk is None` first key keeps None out of the id comparison.
            return sorted(
                matches_by_identity.values(),
                key=lambda f: (f.pk is None, f.pk if f.pk is not None else 0),
            )

        if self.deduplication_algorithm == "legacy":
            if candidates_by_key is None or not unsaved_finding.title:
                return []
            key = (unsaved_finding.title.lower(), unsaved_finding.severity)
            return list(candidates_by_key.get(key, []))

        logger.error(f'Internal error: unexpected deduplication_algorithm: "{self.deduplication_algorithm}"')
        return []

    def process_matched_finding(
        self,
        unsaved_finding: Finding,
        existing_finding: Finding,
    ) -> tuple[Finding, bool]:
        """
        Determine how to handle the an existing finding based on the status
        that is possesses at the time of reimport
        """
        if existing_finding.false_p or existing_finding.out_of_scope or existing_finding.risk_accepted:
            return self.process_matched_special_status_finding(
                unsaved_finding,
                existing_finding,
            )
        if existing_finding.is_mitigated:
            return self.process_matched_mitigated_finding(
                unsaved_finding,
                existing_finding,
            )
        return self.process_matched_active_finding(
            unsaved_finding,
            existing_finding,
        )

    def process_matched_special_status_finding(
        self,
        unsaved_finding: Finding,
        existing_finding: Finding,
    ) -> tuple[Finding, bool]:
        """
        Determine if there is parity between statuses of the new and existing finding.
        If so, do not touch either finding, and move on to the next unsaved finding
        """
        logger.debug(
            f"Skipping existing finding (it is marked as false positive: {existing_finding.false_p} "
            f"and/or out of scope: {existing_finding.out_of_scope} or is a risk accepted: "
            f"{existing_finding.risk_accepted}) - {existing_finding.id}: {existing_finding.title} "
            f"({existing_finding.component_name} - {existing_finding.component_version})",
        )
        # If all statuses are the same between findings, we can safely move on to the next
        # finding in the report. Return True here to force a continue in the loop
        if (
            existing_finding.false_p == unsaved_finding.false_p
            and existing_finding.out_of_scope == unsaved_finding.out_of_scope
            and existing_finding.risk_accepted == unsaved_finding.risk_accepted
        ):
            self.unchanged_items.append(existing_finding.id)
            return existing_finding, True
        # The statuses differ, but we do not sync a false positive, out of scope or risk accepted status
        # from the scanner. The report still contains the finding, so it goes in 'unchanged_items': otherwise
        # close_old_findings would mitigate it, and a status set without a save (false-positive history's
        # bulk update) leaves the finding unmitigated, so nothing would stop it.
        # We however do not exit the loop as we do want to update the endpoints/locations (in case some
        # endpoints/locations were fixed)
        self.unchanged_items.append(existing_finding.id)
        return existing_finding, False

    def process_matched_mitigated_finding(
        self,
        unsaved_finding: Finding,
        existing_finding: Finding,
    ) -> tuple[Finding, bool]:
        """
        Determine how mitigated the existing and new findings really are. We need
        to cover circumstances where mitigation timestamps are different, and
        decide which one to honor
        """
        # The columns as loaded, before anything below changes them: a reactivation is written with
        # its matching batch, and the write carries the columns that changed (_flush_reactivation_writes).
        loaded = self.loaded_finding_columns(existing_finding)
        if existing_finding.fix_available != unsaved_finding.fix_available:
            existing_finding.fix_available = unsaved_finding.fix_available
            existing_finding.fix_version = unsaved_finding.fix_version

        # if the reimported item has a mitigation time, we can compare
        if unsaved_finding.is_mitigated:
            # The new finding is already mitigated, so nothing to change on the
            # the existing finding
            self.unchanged_items.append(existing_finding.id)
            # Look closer at the mitigation timestamp
            if unsaved_finding.mitigated:
                logger.debug(f"item mitigated time: {unsaved_finding.mitigated.timestamp()}")
                logger.debug(f"finding mitigated time: {existing_finding.mitigated.timestamp()}")
                # Determine if the mitigation timestamp is the same between the new finding
                # and the existing finding. If they are, we do not need any further processing
                if unsaved_finding.mitigated.timestamp() == existing_finding.mitigated.timestamp():
                    msg = (
                        "New imported finding and already existing finding have the same mitigation "
                        "date, will skip as they are the same."
                    )
                else:
                    msg = (
                        "New imported finding and already existing finding are both mitigated but "
                        "have different dates, not taking action"
                    )
                logger.debug(msg)
                # Return True here to force the loop to continue to the next finding
                return existing_finding, True
            # even if there is no mitigation time, skip it, because both the current finding and
            # the reimported finding are is_mitigated
            # Return True here to force the loop to continue
            return existing_finding, True
        if self.do_not_reactivate:
            logger.debug(
                "Skipping reactivating by user's choice do_not_reactivate: "
                f" - {existing_finding.id}: {existing_finding.title} "
                f"({existing_finding.component_name} - {existing_finding.component_version})",
            )
            # Search for an existing note that this finding has been skipped for reactivation
            # before this current time
            reactivated_note_text = f"Finding has skipped reactivation from {self.scan_type} re-upload with user decision do_not_reactivate."
            existing_note = existing_finding.notes.filter(
                entry=reactivated_note_text,
                author=self.user,
            )
            # If a note has not been left before, we can skip this finding
            if len(existing_note) == 0:
                note = Notes(
                    entry=reactivated_note_text,
                    author=self.user,
                )
                note.save()
                existing_finding.notes.add(note)
            # Return True here to force the loop to continue to the next finding
            return existing_finding, True
        logger.debug(
            f"Reactivating:  - {existing_finding.id}: {existing_finding.title} "
            f"({existing_finding.component_name} - {existing_finding.component_version})",
        )
        existing_finding.mitigated = None
        existing_finding.is_mitigated = False
        existing_finding.mitigated_by = None
        # A duplicate finding must stay inactive/unverified (see set_duplicate and the
        # "Duplicate findings cannot be verified or active" form validation). Un-mitigate it
        # but do not reactivate it, otherwise we create an invalid active/verified duplicate state.
        if existing_finding.duplicate:
            existing_finding.active = False
            existing_finding.verified = False
        else:
            existing_finding.active = True
            if self.verified is not None:
                existing_finding.verified = self.verified

        component_name = getattr(unsaved_finding, "component_name", None)
        component_version = getattr(unsaved_finding, "component_version", None)
        existing_finding.component_name = existing_finding.component_name or component_name
        existing_finding.component_version = existing_finding.component_version or component_version
        if existing_finding.get_sla_configuration().restart_sla_on_reactivation:
            # restart the sla start date to the current date, finding.save() will set new sla_expiration_date
            existing_finding.sla_start_date = self.now
        existing_finding = self.process_cve(existing_finding)
        if existing_finding.get_sla_configuration().restart_sla_on_reactivation:
            # restart the sla start date to the current date, finding.save() will set new sla_expiration_date
            existing_finding.sla_start_date = self.now
        # Written with the rest of its matching batch's reactivations, as save_no_options() would write it
        # (no dedupe before endpoints/locations are added: post-processing runs in the calling method).
        self.queue_reactivation_write(existing_finding, loaded)

        if existing_finding.duplicate:
            note_entry = f"Un-mitigated by {self.scan_type} re-upload but kept inactive because the finding is a duplicate."
        else:
            note_entry = f"Re-activated by {self.scan_type} re-upload."
        self.location_handler.record_reactivations_for_finding(existing_finding)
        self.queue_reactivation_note(existing_finding, note_entry)
        self.reactivated_items.append(existing_finding.id)
        # The new finding is active while the existing on is mitigated. The existing finding needs to
        # be updated in some way
        # Return False here to make sure further processing happens
        return existing_finding, False

    def queue_reactivation_write(self, finding: Finding, loaded: dict) -> None:
        """
        Hold a finding process_matched_mitigated_finding reactivated, to be written with the rest of its
        matching batch's reactivations by _flush_reactivation_writes.

        Saving it here took one UPDATE per finding (and save()'s per-row overhead), so a reimport that
        reopened hundreds of findings spent most of its time on these writes. ``loaded`` is the
        finding's columns before the reactivation changed them (loaded_finding_columns()).
        """
        pending = getattr(self, "_pending_reactivation_writes", None)
        if pending is None:
            # An importer built without process_findings (a subclass's own matching driver)
            pending = self._pending_reactivation_writes = {}
        pending.setdefault(id(finding), (finding, loaded))

    def reactivation_write_pending(self, finding: Finding) -> bool:
        """Whether ``finding`` is a reactivation this matching batch has not written yet."""
        return id(finding) in (getattr(self, "_pending_reactivation_writes", None) or {})

    def _flush_reactivation_writes(self) -> set[int]:
        """
        Write the reactivations queue_reactivation_write held, as save_no_options() writes each one.

        One bulk write for all of them, with every finding's pre_save and post_save
        (write_findings_as_saved). A finding deleted since it was matched is left deleted, as the
        per-finding save left it (save_matched_finding): it is not written, counted or noted as
        reactivated. Runs before anything reads the reactivated rows back: the batch's notes, its
        post-processing (_flush_post_processing_batch) and the next matching batch. Returns the ids of
        the deleted ones.
        """
        pending, self._pending_reactivation_writes = getattr(self, "_pending_reactivation_writes", None) or {}, {}
        if not pending:
            return set()
        entries = list(pending.values())
        db = router.db_for_write(Finding)
        with transaction.atomic(using=db):
            # Locked until the write commits, so a delete cannot slip in between this check and the write.
            live = set(
                Finding.objects.using(db)
                .filter(pk__in=[finding.pk for finding, _ in entries])
                .order_by("pk")
                .select_for_update()
                .values_list("pk", flat=True),
            )
            written = [(finding, loaded) for finding, loaded in entries if finding.pk in live]
            if written:
                self.write_findings_as_saved(
                    [finding for finding, _ in written],
                    [loaded for _, loaded in written],
                    {"active", "is_mitigated", "mitigated", "mitigated_by", "verified", "sla_start_date"},
                    db,
                )
        vanished = {finding.pk for finding, _ in entries if finding.pk not in live}
        if vanished:
            logger.info("Findings %s were deleted while this import was reactivating them; leaving them deleted", sorted(vanished))
            self.reactivated_items = [finding_id for finding_id in self.reactivated_items if finding_id not in vanished]
            for findings in (getattr(self, "_pending_reactivation_notes", None) or {}).values():
                findings[:] = [finding for finding in findings if finding.pk not in vanished]
        if written:
            self.reactivations_written([finding for finding, _ in written])
        return vanished

    def _write_batch_reactivations(
        self,
        batch_findings_to_dispatch: list[tuple[Finding, bool]],
        batch_findings: list[Finding],
    ) -> None:
        """
        Write the batch's reactivations (_flush_reactivation_writes) and drop the findings deleted since
        they were matched from its post-processing, as when a finding's own save found it gone.
        """
        vanished = self._flush_reactivation_writes()
        if vanished:
            batch_findings_to_dispatch[:] = [entry for entry in batch_findings_to_dispatch if entry[0].pk not in vanished]
            batch_findings[:] = [finding for finding in batch_findings if finding.pk not in vanished]

    def reactivations_written(self, findings: list[Finding]) -> None:
        """Called with the reactivated findings once _flush_reactivation_writes has written them. A hook for subclasses."""

    def queue_reactivation_note(self, finding: Finding, note_entry: str) -> None:
        """
        Leave ``note_entry`` on a finding this reimport reactivated, written with the rest of
        its matching batch's reactivation notes by _flush_reactivation_notes.

        Writing it here took three statements per finding (the note, then the link's existence
        check and INSERT), so a reimport that reopened hundreds of findings cost hundreds of
        round trips for the notes alone.
        """
        pending = getattr(self, "_pending_reactivation_notes", None)
        if pending is None:
            # An importer built without process_findings (a subclass's own matching driver)
            pending = self._pending_reactivation_notes = {}
        pending.setdefault(note_entry, []).append(finding)

    def _flush_reactivation_notes(self) -> None:
        """
        Write the notes queue_reactivation_note held, one bulk write per note text.

        Through _add_note_to_findings, the close's batched writer, so each finding still gets a
        note of its own and every receiver of the note's save and the link's m2m_changed signals
        runs as it did for notes.add(). Runs once per matching batch, before the batch's new
        findings are post-processed.
        """
        # The notes go on reactivated rows: write those first.
        self._flush_reactivation_writes()
        pending, self._pending_reactivation_notes = getattr(self, "_pending_reactivation_notes", None) or {}, {}
        pending = {note_entry: findings for note_entry, findings in pending.items() if findings}
        if not pending:
            return
        db = router.db_for_write(Finding)
        with transaction.atomic(using=db):
            for note_entry, findings in pending.items():
                self._add_note_to_findings(findings, note_entry, db)

    def _flush_reactivation_notes_after_failure(self) -> None:
        """
        Write the notes still queued when matching fails part way through a batch.

        A failure while writing them is logged rather than raised, so it never replaces the
        error that stopped the reimport.
        """
        try:
            self._flush_reactivation_notes()
        except Exception:
            logger.exception("could not write the reactivation notes of a reimport that failed")

    @staticmethod
    def _normalized_occurrence_count(value) -> int | None:
        """Return a parser-supplied occurrence count as an int, or None when it is absent or unusable."""
        if value is None or isinstance(value, bool):
            return None
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    def process_matched_active_finding(
        self,
        unsaved_finding: Finding,
        existing_finding: Finding,
    ) -> tuple[Finding, bool]:
        """
        The existing finding must be active here, so we need to compare it
        closely with the new finding coming in and determine how to proceed
        """
        # if finding associated to new item is none of risk accepted, mitigated, false positive or out of scope
        # existing findings may be from before we had component_name/version fields
        logger.debug(
            f"Updating existing finding: {existing_finding.id}: {existing_finding.title} "
            f"({existing_finding.component_name} - {existing_finding.component_version})",
        )
        # First check that the existing finding is definitely not mitigated
        if not (existing_finding.mitigated and existing_finding.is_mitigated):
            logger.debug("Reimported item matches a finding that is currently open.")
            if existing_finding.fix_available != unsaved_finding.fix_available:
                existing_finding.fix_available = unsaved_finding.fix_available
                existing_finding.fix_version = unsaved_finding.fix_version
            # The occurrence count is not part of any hash_code configuration, so a report
            # that reports a different count still matches the stored finding. Refresh it,
            # otherwise the count stays at whatever the first import of the report saw.
            # A report that carries no count leaves the stored one alone. Parsers may hand
            # over the count as a string (StackHawk's "totalCount": "10"), so compare as int:
            # comparing "10" with 10 would rewrite every matched finding on every reimport.
            reported_count = self._normalized_occurrence_count(unsaved_finding.nb_occurences)
            if reported_count is not None and existing_finding.nb_occurences != reported_count:
                existing_finding.nb_occurences = reported_count
                if not self.save_matched_finding(existing_finding, no_options=True):
                    return existing_finding, True
            if unsaved_finding.is_mitigated:
                logger.debug("Reimported mitigated item matches a finding that is currently open, closing.")
                # TODO: Implement a date comparison for opened defectdojo findings before closing them by reimporting,
                # as they could be force closed by the scanner but a DD user forces it open ?
                logger.debug(
                    f"Closing: {existing_finding.id}: {existing_finding.title} "
                    f"({existing_finding.component_name} - {existing_finding.component_version})",
                )
                existing_finding.mitigated = unsaved_finding.mitigated
                existing_finding.is_mitigated = True
                existing_finding.mitigated_by = unsaved_finding.mitigated_by
                existing_finding.active = False
                if self.verified is not None:
                    existing_finding.verified = self.verified
                existing_finding = self.process_cve(existing_finding)
                if not self.save_matched_finding(existing_finding, no_options=True):
                    return existing_finding, True
                existing_finding.notes.create(
                    author=self.user,
                    entry=f"Mitigated by {self.test.test_type} re-upload.",
                )
                self.actively_closed_matches.append(existing_finding.id)

            elif unsaved_finding.risk_accepted or unsaved_finding.false_p or unsaved_finding.out_of_scope:
                logger.debug("Reimported mitigated item matches a finding that is currently open, closing.")
                logger.debug(
                    f"Closing: {existing_finding.id}: {existing_finding.title} "
                    f"({existing_finding.component_name} - {existing_finding.component_version})",
                )
                existing_finding.risk_accepted = unsaved_finding.risk_accepted
                existing_finding.false_p = unsaved_finding.false_p
                existing_finding.out_of_scope = unsaved_finding.out_of_scope
                existing_finding.active = False
                if self.verified is not None:
                    existing_finding.verified = self.verified
                existing_finding = self.process_cve(existing_finding)
                if not self.save_matched_finding(existing_finding, no_options=True):
                    return existing_finding, True
                existing_finding.notes.create(
                    author=self.user,
                    entry=f"Mitigated by {self.test.test_type} re-upload.",
                )
                self.actively_closed_matches.append(existing_finding.id)
            else:
                # if finding is the same but list of affected was changed, finding is marked as unchanged. This is a known issue
                self.unchanged_items.append(existing_finding.id)
        # Set the component name and version on the existing finding if it is present
        # on the old finding, but not present on the existing finding (do not override)
        component_name = getattr(unsaved_finding, "component_name", None)
        component_version = getattr(unsaved_finding, "component_version", None)
        if (component_name is not None and not existing_finding.component_name) or (
            component_version is not None and not existing_finding.component_version
        ):
            existing_finding.component_name = existing_finding.component_name or component_name
            existing_finding.component_version = existing_finding.component_version or component_version
            if not self.save_matched_finding(existing_finding, no_options=True):
                return existing_finding, True
        # Return False here to make sure further processing happens
        return existing_finding, False

    def process_finding_that_was_not_matched(
        self,
        unsaved_finding: Finding,
    ) -> tuple[Finding, bool]:
        """
        Prepare a new finding from the one parsed from the report. Not persisted here:
        the caller queues it and persist_new_findings() writes it (batched, via
        _drain_pending_new_findings()) once this matching batch finishes, so a
        same-report duplicate later in the batch can still be added to this batch's
        candidates via add_new_finding_to_candidates -- see that method and
        match_finding_to_candidate_reimport for why the candidate lists tolerate an
        unsaved finding.
        """
        # Set some explicit settings
        unsaved_finding.reporter = self.user
        unsaved_finding.last_reviewed = self.now
        unsaved_finding.last_reviewed_by = self.user
        # indicates an override. Otherwise, do not change the value of unsaved_finding.active
        if self.active is not None:
            unsaved_finding.active = self.active
        # indicates an override. Otherwise, do not change the value of verified
        if self.verified is not None:
            unsaved_finding.verified = self.verified
        # scan_date was provided, override value from parser
        if self.scan_date_override:
            unsaved_finding.date = self.scan_date.date()
        unsaved_finding = self.process_cve(unsaved_finding)
        finding = unsaved_finding
        # Force parsers to use unsaved_tags (stored in finding_post_processing function below)
        finding.tags = None
        logger.debug(
            "Reimport found no existing match; will create a new finding: "
            f"{finding.title} ({finding.component_name} - {finding.component_version})",
        )
        # Manage the finding grouping selection. The finding is saved later, so its group is
        # named from the title save() will store, the name the import gave the group.
        finding_will_be_grouped = self.process_finding_groups(
            unsaved_finding,
            self.group_names_to_findings_dict,
            unsaved=True,
            legacy_group_names=self.legacy_group_names,
        )
        # Process any request/response pairs
        self.process_request_response_pairs(unsaved_finding)
        return unsaved_finding, finding_will_be_grouped

    def persist_new_finding(self, finding: Finding) -> None:
        """
        Write a single finding the report did not match to an existing one.

        Called once per finding, by this class's persist_new_findings() default below --
        not directly by process_finding_that_was_not_matched() any more, now that new
        findings are queued (see _pending_new_findings) and persist_new_findings() writes
        the whole matching batch at once via _drain_pending_new_findings().

        This is intentionally a separate method (like get_original_findings and
        get_reimport_match_candidates_for_batch) so a downstream edition can defer just
        the write for a single finding -- accumulate here, and drain the buffer in
        _flush_post_processing_batch (before calling super(), so the rows exist by the
        time anything in that block reads a primary key) -- without reimplementing
        persist_new_findings() or copying process_finding_that_was_not_matched(). An
        edition that instead wants one bulk multi-row write for the whole batch overrides
        persist_new_findings() directly.

        Overriding this is a supported way to defer the write. Everything between the
        original call site and here -- grouping, the new_items list, request/response
        pairs -- is safe on an unwritten finding, and that work is deliberately kept
        that way.
        """
        finding.save_no_options()

    def persist_new_findings(self, prepared_findings: list[Finding]) -> list[Finding]:
        """
        Persist this matching batch's new findings, one at a time via persist_new_finding().

        Overrides BaseImporter's per-instance save_no_options() loop so a downstream
        edition wanting only per-finding deferral (see persist_new_finding()) does not
        also have to override this method: the default here calls into it, so overriding
        persist_new_finding() alone is enough. An edition wanting a genuine bulk write
        instead overrides this method and ignores persist_new_finding() entirely.
        """
        for finding in prepared_findings:
            self.persist_new_finding(finding)
        return prepared_findings

    def reconcile_vulnerability_ids(
        self,
        finding: Finding,
    ) -> Finding:
        """
        Reconcile vulnerability IDs for an existing finding.
        Accumulates changes into pending_vuln_id_deletes / pending_vulnerability_ids
        for batch flush at the batch boundary via flush_vulnerability_ids().
        """
        # A non-string vulnerability id (e.g. a dict nested under "vulnerability_ids"
        # in a Generic Findings Import report) is unhashable for dict.fromkeys and has
        # no .strip(); drop such entries first so reimport does not 500 on the same
        # input the importer already tolerates.
        self.sanitize_vulnerability_ids(finding)
        vulnerability_ids_to_process = list(dict.fromkeys(finding.unsaved_vulnerability_ids or []))

        # Reconcile CWEs independently of the vulnerability_ids early-exit below (CWEs may change
        # while vulnerability_ids do not, and vice versa).
        self.reconcile_cwes(finding)

        # Read the existing ids through the entity read helper (not a legacy relation). The prefetch
        # is matched upstream (the reimport finding query uses vulnerability_id_prefetch()), so this
        # stays a no-query read.
        from dojo.vulnerability.queries import finding_vulnerability_id_strings  # noqa: PLC0415 -- avoid import cycle

        # A finding that has not been written yet has no persisted vulnerability ids, and the read
        # helper raises on it ("instance needs to have a primary key value before this relationship
        # can be used"). Treating it as empty is exact rather than a workaround: there are no rows
        # to compare against, so every parsed id is new. This lets an importer that buffers inserts
        # reconcile a finding's vulnerability ids before flushing the buffer.
        existing_vuln_ids = set(finding_vulnerability_id_strings(finding)) if finding.pk else set()
        new_vuln_ids = set(vulnerability_ids_to_process)

        # Early exit if unchanged — no DB work needed
        if existing_vuln_ids == new_vuln_ids:
            logger.debug(
                f"Skipping vulnerability_ids update for finding {finding.id} - "
                f"vulnerability_ids unchanged: {sorted(existing_vuln_ids)}",
            )
            return finding

        # Accumulate delete + insert for batch flush (entity references).
        self.vulnerability_id_manager.record_reconcile(finding, vulnerability_ids_to_process)
        if vulnerability_ids_to_process:
            finding.cve = vulnerability_ids_to_process[0]
        else:
            finding.cve = None
        return finding

    def finding_post_processing(
        self,
        finding: Finding,
        finding_from_report: Finding,
        *,
        is_matched_finding: bool = False,
        tag_accumulator: list,
    ) -> Finding:
        """
        Save all associated objects to the finding after it has been saved
        for the purpose of foreign key restrictions
        """
        # Copy unsaved items from the parser output onto the saved finding so record_for_finding can read them
        finding.unsaved_locations = getattr(finding_from_report, "unsaved_locations", [])
        finding.unsaved_endpoints = getattr(finding_from_report, "unsaved_endpoints", [])
        self.location_handler.record_for_finding(finding, self.endpoints_to_add or None)
        # For matched/existing findings, do not update tags from the report,
        # consistent with how other fields are handled on reimport.
        if not is_matched_finding:
            # Parsers shouldn't use the tags field, and use unsaved_tags instead.
            # Merge any tags set by parser into unsaved_tags
            tags_from_parser = finding_from_report.tags if isinstance(finding_from_report.tags, list) else []
            unsaved_tags_from_parser = finding_from_report.unsaved_tags if isinstance(finding_from_report.unsaved_tags, list) else []
            merged_tags = unsaved_tags_from_parser + tags_from_parser
            if merged_tags:
                finding_from_report.unsaved_tags = merged_tags
            if finding_from_report.unsaved_tags:
                cleaned_tags = clean_tags(finding_from_report.unsaved_tags)
                if isinstance(cleaned_tags, list):
                    tag_accumulator.append((finding, cleaned_tags))
                elif isinstance(cleaned_tags, str):
                    tag_accumulator.append((finding, [cleaned_tags]))
        # Process any files
        if finding_from_report.unsaved_files:
            finding.unsaved_files = finding_from_report.unsaved_files
        self.process_files(finding)
        # Process vulnerability IDs
        # Copy unsaved_vulnerability_ids from the report finding to the existing finding
        # so reconcile_vulnerability_ids can process them
        # Always set it (even if empty list) so we can clear existing IDs when report has none
        finding.unsaved_vulnerability_ids = finding_from_report.unsaved_vulnerability_ids or []
        # Store the current cve value to check if it changes
        old_cve = finding.cve
        # legacy cve field has already been processed/set earlier
        finding = self.reconcile_vulnerability_ids(finding)
        # Save the finding only if the cve field was changed by save_vulnerability_ids
        # This is temporary as the cve field will be phased out
        #
        # Only for a finding that already has a row. This save exists to push a changed cve onto
        # an existing record; for a finding an importer is still buffering there is nothing to
        # update, and saving here would insert it early -- defeating the buffering and splitting
        # one batched INSERT into per-finding ones. The value rides along when the buffer flushes.
        #
        # Nor for a reactivation this batch has not written yet: that write carries the changed cve.
        if finding.cve != old_cve and finding.pk and not self.reactivation_write_pending(finding):
            self.save_matched_finding(finding)
        return finding

    def process_groups_for_all_findings(
        self,
        **kwargs: dict,
    ) -> None:
        """
        Add findings to a group that may or may not exist, based upon the users
        selection at import time
        """
        finding_helper.add_findings_to_auto_groups(
            self.group_names_to_findings_dict,
            self.group_by,
            create_finding_groups_for_all_findings=self.create_finding_groups_for_all_findings,
            # set by process_findings; a caller that grouped findings itself recorded none
            legacy_names=getattr(self, "legacy_group_names", None),
            **kwargs,
        )
        # We dont check if the finding jira sync is applicable quite yet until we can get in the loop
        # but this is a way to at least make it that far
        if self.push_to_jira or getattr(self.jira_instance, "finding_jira_sync", False):
            # The decision reads each name's group and JIRA issue: loaded for every name at once, not per group
            first_findings = self._first_findings_with_jira(self.group_names_to_findings_dict.values())
            for findings in self.group_names_to_findings_dict.values():
                first = first_findings.get(findings[0].id, findings[0])
                object_to_push = first.finding_group if first.finding_group is not None else first
                # Check the push_to_jira flag again to potentially shorty circuit without checking for existing findings
                if self.push_to_jira or jira_services.is_keep_in_sync(object_to_push, prefetched_jira_instance=self.jira_instance):
                    jira_services.push(object_to_push)
        # We dont check if the finding jira sync is applicable quite yet until we can get in the loop
        # but this is a way to at least make it that far
        if self.findings_groups_enabled and (self.push_to_jira or getattr(self.jira_instance, "finding_jira_sync", False)):
            finding_group_ids = self._open_finding_group_ids(self.reactivated_items + self.unchanged_items)
            for finding_group in Finding_Group.objects.filter(id__in=finding_group_ids).select_related("jira_issue"):
                # Check the push_to_jira flag again to potentially shorty circuit without checking for existing findings
                if self.push_to_jira or jira_services.is_keep_in_sync(finding_group, prefetched_jira_instance=self.jira_instance):
                    jira_services.push(finding_group)

    @staticmethod
    def _first_findings_with_jira(grouped_findings) -> dict[int, Finding]:
        """The first finding of each name by id, with its JIRA issue, its group and the group's JIRA issue."""
        first_ids = [findings[0].id for findings in grouped_findings]
        loaded: dict[int, Finding] = {}
        for chunk in batched(first_ids, _CLOSE_OLD_FINDINGS_STATUS_FIELDS_CHUNK, strict=False):
            loaded.update(
                Finding.objects.filter(id__in=chunk)
                .select_related("jira_issue")
                .prefetch_related("finding_group_set__jira_issue")
                .in_bulk(),
            )
        return loaded

    @staticmethod
    def _open_finding_group_ids(finding_ids: list[int]) -> set[int]:
        """
        Ids of the groups of these findings that are not mitigated.

        Read from id lists, a chunk at a time. A subquery joining dojo_finding to the membership
        table under the group read let the planner, on statistics that saw few groups, probe the
        whole id list once per membership for every group (94 s for 200 groups on 10M findings).
        """
        through = Finding_Group.findings.through
        group_ids: set[int] = set()
        for chunk in batched(finding_ids, _CLOSE_OLD_FINDINGS_STATUS_FIELDS_CHUNK, strict=False):
            open_ids = list(Finding.objects.filter(id__in=chunk, is_mitigated=False).values_list("id", flat=True))
            if open_ids:
                group_ids.update(through.objects.filter(finding_id__in=open_ids).values_list("finding_group_id", flat=True))
        return group_ids

    def calculate_unsaved_finding_hash_code(
        self,
        unsaved_finding: Finding,
    ) -> str:
        # this is overridden in Pro, but will still call this via super()
        deduplicationLogger.debug("Calculating hash code for unsaved finding")
        return unsaved_finding.compute_hash_code()
