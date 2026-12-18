"""Scorers for the scoping options whose score is worked out from uploaded evidence.

Every scorer has one signature (see :mod:`ghostwriter.rolodex.scoring.types`) and
is listed in :mod:`ghostwriter.rolodex.scoring.registry`.
``Project.rebuild_data_artifacts`` runs the ones in scope through
:mod:`ghostwriter.rolodex.scoring.apply`.
"""
