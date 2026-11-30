"""Bounded, value-free errors shared by the offline U02 package tools."""


class PackageError(Exception):
    """A stable error code: never include a path, configuration value or secret."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code
