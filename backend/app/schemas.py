"""Pydantic request models."""
from __future__ import annotations

from datetime import date
from typing import Literal

from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=256)


class AcceptanceRequest(BaseModel):
    reason: str = Field(min_length=3, max_length=1000)
    owner: str = Field(min_length=2, max_length=160)
    expires_on: date


class IngestionRequest(BaseModel):
    mode: Literal["nessus_api", "existing_data"]
    date_from: date | None = None
    date_to: date | None = None
