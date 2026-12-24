import logging
import os
from logging.config import dictConfig

from celery import Celery, Task
from celery.signals import setup_logging
from django.conf import settings

logger = logging.getLogger(__name__)

# set the default Django settings module for the 'celery' program.
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "dojo.settings.settings")


def scheduled_task_names() -> set[str]:
    """The names of the tasks beat runs: ``CELERY_BEAT_SCHEDULE`` plus entries added with ``add_periodic_task``."""
    schedule = {**settings.CELERY_BEAT_SCHEDULE, **(app.conf.beat_schedule or {})}
    return {entry["task"] for entry in schedule.values()}


def paused_by_read_only_mode(task_name: str) -> bool:
    """
    True when read-only mode is on and ``task_name`` is a scheduled task it pauses.

    Every scheduled task is paused, except the ones named in ``READ_ONLY_MODE_ALLOWED_TASKS``.
    The setting is read only for a scheduled task, so other tasks cost nothing extra.
    """
    if task_name in getattr(settings, "READ_ONLY_MODE_ALLOWED_TASKS", ()):
        return False
    if task_name not in scheduled_task_names():
        return False
    from dojo.utils import get_system_setting  # noqa: PLC0415 circular import
    return bool(get_system_setting("read_only_mode"))


class DojoAsyncTask(Task):

    """
    Base task class that provides dojo_async_task functionality without using a decorator.

    This class:
    - Injects user context into task kwargs (on dispatch via apply_async)
    - Restores user context in the worker (on execution via __call__)
    - Tracks task calls for performance testing
    - Supports all Celery features (signatures, chords, groups, chains)
    """

    def __call__(self, *args, **kwargs):
        """
        Restore user context in the celery worker via crum.impersonate.

        Also resets the request/task-scoped L1 settings cache at the start of every
        task (including eager): a prefork worker reuses its thread across tasks, so an
        L1 value cached during a prior task (e.g. System_Settings) would otherwise be
        served stale even after another process changed and saved it. There is no
        shared tier, so a reset task re-reads each singleton once from the DB.

        The apply_async method injects ``async_user_id`` into kwargs when a task
        is dispatched. Here we pop it, resolve to a user instance, and set it
        as the current user in thread-local storage so that all downstream
        code — including nested dojo_dispatch_task calls — sees the correct
        user via get_current_user().

        When a task is called directly (not via apply_async), async_user_id is
        not in kwargs. In that case we leave the existing crum context
        intact so that callers who already set a user (e.g. via
        crum.impersonate in tests or request middleware) are not disrupted.
        """
        from dojo.caching import reset_l1_cache  # noqa: PLC0415
        from dojo.request_cache import begin_task_cache, end_task_cache  # noqa: PLC0415
        reset_l1_cache()
        if paused_by_read_only_mode(self.name):
            logger.info("Read-only mode is on: skipped scheduled task %s", self.name)
            return None
        # Install a fresh task-scoped request-cache (begin) and drop it afterwards
        # (end), so cache_for_request_or_task can memoize within this task without a
        # value leaking to the next task on this reused worker thread. A task run in the
        # foreground inside another one gives the outer task its cache back when it ends.
        outer_task_cache = begin_task_cache()
        try:
            if "async_user_id" not in kwargs:
                return super().__call__(*args, **kwargs)

            import crum  # noqa: PLC0415

            from dojo.models import Dojo_User  # noqa: PLC0415 circular import

            user_id = kwargs.pop("async_user_id")
            user = Dojo_User.objects.filter(pk=user_id).first() if user_id else None
            with crum.impersonate(user):
                return super().__call__(*args, **kwargs)
        finally:
            end_task_cache(outer_task_cache)

    def apply_async(self, args=None, kwargs=None, **options):
        """Override apply_async to inject user context and track tasks."""
        from dojo.decorators import dojo_async_task_counter  # noqa: PLC0415 circular import
        from dojo.utils import get_current_user  # noqa: PLC0415 circular import

        if kwargs is None:
            kwargs = {}

        # Inject user context for Dojo tasks only. Celery built-in tasks (e.g.
        # celery.backend_cleanup) do not accept custom kwargs.
        task_name = self.name or ""
        if not task_name.startswith("celery.") and "async_user_id" not in kwargs:
            user = get_current_user()
            kwargs["async_user_id"] = user.id if user else None

        # Control flag used for sync/async decision; never pass into the task itself
        kwargs.pop("force_sync", None)

        # Track dispatch
        dojo_async_task_counter.incr(
            self.name,
            args=args,
            kwargs=kwargs,
        )

        # Call parent to execute async
        return super().apply_async(args=args, kwargs=kwargs, **options)


class PluggableContextTask(DojoAsyncTask):

    """
    Extends DojoAsyncTask with pluggable context managers loaded from settings.

    CELERY_TASK_CONTEXT_MANAGERS is a list of dotted paths to callables that
    return context managers. Each task execution is wrapped in all of them.
    This replaces the celery signal-based approach (task_prerun/task_postrun)
    which does not work reliably with prefork worker pools.
    """

    def __call__(self, *args, **kwargs):
        from contextlib import ExitStack  # noqa: PLC0415

        from django.utils.module_loading import import_string  # noqa: PLC0415

        cm_paths = getattr(settings, "CELERY_TASK_CONTEXT_MANAGERS", [])
        if not cm_paths:
            return super().__call__(*args, **kwargs)

        # ExitStack ensures all entered context managers are properly exited
        # (via __exit__) even if the task raises an exception, so cleanup
        # and batch dispatch always happen.
        with ExitStack() as stack:
            for path in cm_paths:
                cm_factory = import_string(path)
                stack.enter_context(cm_factory())
            return super().__call__(*args, **kwargs)


class PgHistoryTask(PluggableContextTask):

    """
    Custom Celery base task that automatically applies pghistory context.

    This class inherits from PluggableContextTask to provide:
    - User context injection and task tracking (from DojoAsyncTask)
    - Pluggable context managers from settings (from PluggableContextTask)
    - Automatic pghistory context application (from this class)

    When a task is dispatched via dojo_dispatch_task or dojo_async_task, the current
    pghistory context is captured and passed in kwargs as "_pgh_context". This base
    class extracts that context and applies it before running the task, ensuring all
    database events share the same context as the original request.
    """

    def __call__(self, *args, **kwargs):
        # Import here to avoid circular imports during Celery startup
        from dojo.pghistory_utils import get_pghistory_context_manager  # noqa: PLC0415

        # Extract context from kwargs (won't be passed to task function)
        pgh_context = kwargs.pop("_pgh_context", None)

        with get_pghistory_context_manager(pgh_context):
            return super().__call__(*args, **kwargs)


app = Celery("dojo", task_cls=PgHistoryTask)

app.config_from_object("django.conf:settings", namespace="CELERY")

app.autodiscover_tasks(lambda: settings.INSTALLED_APPS)


@app.task(bind=True)
def debug_task(self):
    logger.info(f"Request: {self.request!r}")


def _logging_level_value(level):
    if isinstance(level, int):
        return level
    return logging.getLevelNamesMapping().get(str(level).upper())


@setup_logging.connect
def config_loggers(*args, **kwargs):
    logging_config = settings.LOGGING.copy()
    loglevel = kwargs.get("loglevel")
    if loglevel is not None:
        # Apply the process log level to loggers using the DD_LOG_LEVEL default,
        # while preserving per-logger overrides.
        default_level = _logging_level_value(settings.LOG_LEVEL)
        logging_config["loggers"] = {
            name: {**logger_config, "level": loglevel}
            if _logging_level_value(logger_config.get("level")) == default_level
            else logger_config
            for name, logger_config in logging_config.get("loggers", {}).items()
        }
    dictConfig(logging_config)


# from celery import current_app

# _ = current_app.loader.import_default_modules()

# tasks = list(sorted(name for name in current_app.tasks
#                             if not name.startswith('celery.')))

# logger.debug('registered celery tasks:')
# for task in tasks:
#     logger.debug(task)
