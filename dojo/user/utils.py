from dojo.labels import get_labels
from dojo.notes.models import Notes
from dojo.utils import get_system_setting

labels = get_labels()


class Permission_Helper:
    def __init__(self, *args, **kwargs):
        self.name = kwargs.pop("name")
        self.app = kwargs.pop("app")
        self.view = kwargs.pop("view", False)
        self.add = kwargs.pop("add", False)
        self.change = kwargs.pop("change", False)
        self.delete = kwargs.pop("delete", False)

    def display_name(self):
        if self.name == "cicdinfrastructure":
            return "CI/CD Infrastructure"
        if self.name == "bannerconf":
            return "Login Banner"
        if self.name == "github conf":
            return "GitHub Configurations"
        if self.name == "engagement survey":
            return "Questionnaires"
        if self.name == "permission":
            return "Configuration Permissions"
        if self.name == "sla configuration":
            return "SLA Configurations"
        if self.name == "product type":
            return str(labels.ORG_PLURAL_LABEL)
        return self.name.title() + "s"

    def view_codename(self):
        if self.view:
            return f'view_{self.name.replace(" ", "_")}'
        return None

    def add_codename(self):
        if self.add:
            return f'add_{self.name.replace(" ", "_")}'
        return None

    def change_codename(self):
        if self.change:
            return f'change_{self.name.replace(" ", "_")}'
        return None

    def delete_codename(self):
        if self.delete:
            return f'delete_{self.name.replace(" ", "_")}'
        return None

    def codenames(self):
        codenames = []
        if self.view:
            codenames.append(self.view_codename())
        if self.add:
            codenames.append(self.add_codename())
        if self.change:
            codenames.append(self.change_codename())
        if self.delete:
            codenames.append(self.delete_codename())
        return codenames


def get_configuration_permissions_fields(*, include_disabled=False):
    """
    The configuration permissions a user or group can be granted.

    The GitHub, Jira and questionnaire permissions are listed only while their feature is on, unless
    ``include_disabled`` asks for every one of them.
    """
    if include_disabled or get_system_setting("enable_github"):
        github_permissions = [
            Permission_Helper(name="github conf", app="dojo", view=True, add=True, delete=True),
        ]
    else:
        github_permissions = []

    if include_disabled or get_system_setting("enable_jira"):
        jira_permissions = [
            Permission_Helper(name="jira instance", app="dojo", view=True, add=True, change=True, delete=True),
        ]
    else:
        jira_permissions = []

    if include_disabled or get_system_setting("enable_questionnaires"):
        questionnaire_permissions = [
            Permission_Helper(name="engagement survey", app="dojo", view=True, add=True, change=True, delete=True),
            Permission_Helper(name="question", app="dojo", view=True, add=True, change=True),
        ]
    else:
        questionnaire_permissions = []

    rules_permissions = []
    return [
        Permission_Helper(name="cicdinfrastructure", app="dojo", view=True, add=True, change=True, delete=True),
        Permission_Helper(name="development environment", app="dojo", add=True, change=True, delete=True),
        Permission_Helper(name="finding template", app="dojo", view=True, add=True, change=True, delete=True),
        *github_permissions,
        Permission_Helper(name="group", app="auth", view=True, add=True),
        *jira_permissions,
        Permission_Helper(name="language type", app="dojo", view=True, add=True, change=True, delete=True),
        Permission_Helper(name="bannerconf", app="dojo", change=True),
        Permission_Helper(name="announcement", app="dojo", change=True),
        Permission_Helper(name="note type", app="dojo", view=True, add=True, change=True, delete=True),
        Permission_Helper(name="product type", app="dojo", add=True),
        *questionnaire_permissions,
        Permission_Helper(name="regulation", app="dojo", add=True, change=True, delete=True),
        *rules_permissions,
        Permission_Helper(name="sla configuration", app="dojo", view=True, add=True, change=True, delete=True),
        Permission_Helper(name="test type", app="dojo", add=True, change=True),
        Permission_Helper(name="user", app="auth", view=True, add=True, change=True, delete=True),
    ]


def get_configuration_permissions_codenames():
    codenames = []

    for permission_field in get_configuration_permissions_fields():
        codenames.extend(permission_field.codenames())

    return codenames


def user_may_delete_account(acting_user, target_user):
    """
    Whether acting_user is allowed to delete target_user.

    is_superuser and is_staff are both reserved to superusers on the write path
    (UserSerializer.validate), and in Open Source is_staff is an unconditional
    authorization bypass, so deletion honours the same floor.
    """
    if acting_user.is_superuser:
        return True
    return not (target_user.is_superuser or target_user.is_staff)


# Keyed by model label: single_session cannot be imported when its app is not installed.
_HIDDEN_DELETE_PREVIEW_ROWS = {
    "authtoken.Token": "<APITokenIsHidden>",
    "single_session.UserSession": "<SessionIsHidden>",
}


def hidden_note_ids(objects, user):
    """The ids of the notes in objects that user may not read."""
    from dojo.api_v2.prefetch.authorized_querysets import notes_policy  # noqa: PLC0415 circular import

    note_ids = {obj.pk for obj in objects if isinstance(obj, Notes)}
    if not note_ids:
        return note_ids
    return note_ids.difference(notes_policy(user).filter(pk__in=note_ids).values_list("pk", flat=True))


def delete_preview_label(obj, hidden_notes):
    """The text a delete preview shows for obj. Credentials and the notes with an id in hidden_notes are hidden."""
    if isinstance(obj, Notes) and obj.pk in hidden_notes:
        return "<NoteIsHidden>"
    return _HIDDEN_DELETE_PREVIEW_ROWS.get(obj._meta.label) or str(obj)
