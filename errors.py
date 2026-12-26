"""Application level exceptions mapped to HTTP responses."""

from __future__ import annotations


class AppError(Exception):
    """Base error with an HTTP status code."""

    status_code = 400

    def __init__(self, message: str, status_code: int | None = None):
        super().__init__(message)
        self.message = message
        if status_code is not None:
            self.status_code = status_code


class ValidationError(AppError):
    status_code = 400


class NotFoundError(AppError):
    status_code = 404


class ConflictError(AppError):
    status_code = 409


class StoreError(AppError):
    status_code = 500


class ClashAPIError(AppError):
    status_code = 502
