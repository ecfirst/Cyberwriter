"""Helpers shared by the tests of the Profile, Depth and Size model."""

# Django Imports
from django.db import models

# Ghostwriter Libraries
from ghostwriter.rolodex import ca_scope
from ghostwriter.rolodex.models import Project, ProjectType

LEGACY_TYPE_NAME = "Gold"


def ca_type():
    return ProjectType.objects.get_or_create(project_type=ca_scope.CA_PROJECT_TYPE_NAME)[0]


def legacy_type():
    return ProjectType.objects.get_or_create(project_type=LEGACY_TYPE_NAME)[0]


def apply_scope(project, scope, **kwargs):
    """Give ``project`` a scope and the type that carries one, or take both away.

    A scope is only saved on a "Cybersecurity Assessment" project, so the two
    are set together. The caller saves.
    """

    if scope:
        project.project_type = ca_type()
    elif project.project_type_id == ca_type().pk:
        project.project_type = legacy_type()
    project.apply_ca_scope(scope, **kwargs)
    return project


def store_unchecked(project, **fields):
    """Write ``fields`` straight to the row, as a record from before the checks would be.

    ``Project.save()`` and the project manager refuse a type and scope that do
    not belong together. Tests of how such a record is read later need one in
    the database, so this goes under both.
    """

    models.QuerySet.update(Project.objects.filter(pk=project.pk), **fields)
    return Project.objects.get(pk=project.pk)
