"""Admit album room handoffs before retiring their old continuous output.

Only distinct finite window horizons belong in the shared group admission
inventory. Preparing a saved group or custom room set uses the frozen catalog
in memory. The caller must join all old workers and confirm STOP before commit
rechecks the catalog and publishes the replacement selection.
"""
from album import MAX_ALBUM_FRAMES, MAX_ALBUM_SEGMENTS, SEGMENT_FRAMES
from program_output import ProgramGroup
from rooms import Group
from session_groups import GroupSelection, SessionGroupError, SessionGroups


def _horizons(tracks):
    if type(tracks) not in (tuple, list) or not 1 <= len(tracks) <= MAX_ALBUM_SEGMENTS:
        raise SessionGroupError("invalid_group_track_horizons")
    counts = tuple(getattr(track, "frames", None) for track in tracks)
    if (any(type(count) is not int or not 1 <= count <= SEGMENT_FRAMES for count in counts)
            or any(count != SEGMENT_FRAMES for count in counts[1:-1])
            or sum(counts) > MAX_ALBUM_FRAMES):
        raise SessionGroupError("invalid_group_track_horizons")
    # There are at most two partial edges and one full-window size. Keep all
    # distinct horizons without charging a 720-window album as 720 sources.
    return tuple(sorted(set(counts)))


class AlbumGroups:
    """One immutable catalog, prepared-only proposals, and stopped commits."""

    def __init__(self, path, tracks, group_id, *, room_ids=None):
        self._groups = SessionGroups(path, _horizons(tracks))
        self.current = None
        # Construction owns no receiver output, so its initial commit already
        # has the same stopped-output fence required of subsequent commits.
        self.commit(self.prepare(group_id, room_ids))

    def catalog_page(self, offset=0):
        return self._groups.catalog_page(offset)

    def prepare(self, group_id, room_ids=None):
        """Admit every future window before the caller stops the current group."""
        selected = self._groups.prepare(group_id, room_ids)
        if any(profile != "prepared" for profile in selected.profiles.values()):
            raise SessionGroupError("continuous_album_requires_prepared")
        return selected

    def is_current(self, selection):
        return (isinstance(selection, GroupSelection)
                and selection._owner is self._groups.current._owner
                and self._groups.is_current(selection))

    def commit(self, selection):
        """Install a proposal only after the owner confirms every old STOP."""
        if not isinstance(selection, GroupSelection) or not isinstance(selection._group, Group):
            raise SessionGroupError("invalid_group_selection")
        try:
            admitted = self.prepare(selection.group_id, selection.member_ids)
        except (AttributeError, TypeError):
            raise SessionGroupError("invalid_group_selection") from None
        if selection._group != admitted._group:
            raise SessionGroupError("invalid_group_selection")
        preset = self._groups.prepare(selection.group_id)
        override = None if selection._group == preset._group else selection.member_ids
        # Build the complete transport selection before the shared catalog and
        # revision commit. A construction failure leaves the old selection and
        # proposal revision intact. Never reread the preset to replace custom
        # rooms after committing their exact GroupSelection._group.
        replacement = ProgramGroup(self._groups.path, self._groups.catalog_sha256,
                                   selection._group, room_ids=override)
        self._groups.commit(selection)
        self.current = replacement
        return replacement

    @property
    def member_ids(self):
        return self.current.member_ids

    def metadata(self):
        return self.current.selection.metadata()
