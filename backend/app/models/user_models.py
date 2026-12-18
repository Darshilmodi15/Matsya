"""
User, Authentication, and Location validation data models for Matsya (powered by ORCA).
"""
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class UserRole(str, Enum):
    USER = "USER"
    GOVERNMENT = "GOVERNMENT"
    SUPER_ADMIN = "SUPER_ADMIN"


VALID_VESSEL_CLASSES = ("traditional_canoe", "motorized_gillnetter", "mechanized_trawler", "standard")


class UserProfile(BaseModel):
    """Public user profile data."""
    id: str = Field(..., description="Unique user identifier")
    name: str = Field(..., description="Full name")
    email: Optional[str] = Field(default=None, description="Email address")
    mobile_number: Optional[str] = Field(default=None, description="Mobile contact number")
    email_verified: bool = Field(default=False, description="Whether the email address has been verified via OTP")
    phone_verified: bool = Field(default=False, description="Whether the mobile number has been verified")
    preferred_language: str = Field(default="en", description="Preferred Indic language code ('en', 'gu', 'hi', etc.)")
    role: UserRole = Field(default=UserRole.USER, description="Assigned authorization role")
    location_permission_status: str = Field(default="prompt", description="'granted', 'denied', or 'prompt'")
    location_sharing_enabled: bool = Field(default=True, description="Opt-in to emergency location sharing")
    vessel_class: Optional[str] = Field(default=None, description="Vessel operating profile for risk assessment")
    created_at: str = Field(..., description="Profile creation ISO timestamp")
    operational_region: Optional[str] = None
    last_login: Optional[str] = Field(default=None, description="Last login timestamp")


from app.core.input_validation import (
    NAME_MAX_LENGTH,
    NAME_MIN_LENGTH,
    PASSWORD_MIN_LENGTH,
    validate_display_name,
    validate_password_strength,
)
from app.core.phone import normalize_phone_number


class RegisterRequest(BaseModel):
    name: str = Field(..., min_length=NAME_MIN_LENGTH, max_length=NAME_MAX_LENGTH, description="Full user name")
    email: str = Field(..., min_length=5, max_length=255, description="Email address (verified via 6-digit OTP)")
    mobile_number: str = Field(
        ...,
        min_length=10,
        max_length=24,
        description="Mobile number (+91 with 10 digits or international E.164 format)",
    )
    password: str = Field(..., min_length=PASSWORD_MIN_LENGTH, max_length=72, description="Account password")
    preferred_language: str = Field(default="en", max_length=10, description="Default language code")
    turnstile_token: Optional[str] = Field(default=None, max_length=4096, description="Optional Cloudflare Turnstile token")

    @field_validator("name", mode="before")
    @classmethod
    def _validate_name(cls, v: Any) -> str:
        return validate_display_name(v)

    @field_validator("email", mode="before")
    @classmethod
    def _normalize_email(cls, v: Any) -> Any:
        if isinstance(v, str):
            cleaned = v.strip().lower()
            if not cleaned or "@" not in cleaned or "." not in cleaned.split("@")[-1] or any(ch.isspace() for ch in cleaned):
                raise ValueError("Enter a valid email address.")
            return cleaned
        return v

    @field_validator("mobile_number", mode="before")
    @classmethod
    def _validate_and_normalize_mobile(cls, v: Any) -> str:
        if v is None or (isinstance(v, str) and not v.strip()):
            raise ValueError("Mobile number is required.")
        return normalize_phone_number(str(v))

    @field_validator("password")
    @classmethod
    def _check_password_strength(cls, v: str) -> str:
        return validate_password_strength(v)

    @model_validator(mode="after")
    def _check_password_against_identity(self) -> "RegisterRequest":
        validate_password_strength(self.password, email=self.email, name=self.name)
        return self


class RegisterResponse(BaseModel):
    verification_required: bool = Field(default=True, description="Account requires email OTP verification before activation")
    email: str = Field(..., description="Email address where the 6-digit verification code was sent")
    resend_cooldown_seconds: int = Field(default=60, description="Seconds before another OTP can be requested")
    expires_in_seconds: int = Field(default=600, description="OTP validity window in seconds")
    message: str = Field(..., description="User-facing verification prompt")
    user: UserProfile = Field(..., description="Created user profile (inactive until email is verified)")


class VerifyEmailRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(..., min_length=5, max_length=255, description="Registered email address")
    code: str = Field(..., min_length=6, max_length=6, description="6-digit verification code")

    @field_validator("email", mode="before")
    @classmethod
    def _clean_verify_email(cls, v: Any) -> Any:
        return v.strip().lower() if isinstance(v, str) else v

    @field_validator("code", mode="before")
    @classmethod
    def _clean_verify_code(cls, v: Any) -> Any:
        if isinstance(v, str):
            cleaned = v.strip()
            if not cleaned.isdigit() or len(cleaned) != 6:
                raise ValueError("Verification code must be a 6-digit number.")
            return cleaned
        return v


class ResendVerificationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(..., min_length=5, max_length=255, description="Registered email address")

    @field_validator("email", mode="before")
    @classmethod
    def _clean_resend_email(cls, v: Any) -> Any:
        if isinstance(v, str):
            cleaned = v.strip().lower()
            if not cleaned or "@" not in cleaned:
                raise ValueError("Enter a valid email address.")
            return cleaned
        return v


class LoginRequest(BaseModel):
    email_or_phone: str = Field(..., min_length=1, max_length=255, description="Email address or mobile phone number")
    password: str = Field(..., min_length=1, max_length=72, description="Account password")
    turnstile_token: Optional[str] = Field(default=None, max_length=4096, description="Optional Cloudflare Turnstile token")


class AuthResponse(BaseModel):
    access_token: str = Field(..., description="Bearer JWT access token")
    token_type: str = Field(default="bearer", description="Token type")
    user: UserProfile = Field(..., description="Authenticated user profile")


class UpdateProfileRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Optional[str] = Field(default=None, min_length=NAME_MIN_LENGTH, max_length=NAME_MAX_LENGTH)
    preferred_language: Optional[str] = Field(default=None, min_length=2, max_length=10)
    location_permission_status: Optional[str] = Field(default=None, max_length=30)
    location_sharing_enabled: Optional[bool] = None
    vessel_class: Optional[str] = Field(default=None, max_length=40)

    @field_validator("name", mode="before")
    @classmethod
    def _validate_profile_name(cls, v: Any) -> Optional[str]:
        if v is None:
            return None
        return validate_display_name(v)

    @field_validator("vessel_class", mode="before")
    @classmethod
    def _validate_vessel_class(cls, v: Any) -> Optional[str]:
        if v is None:
            return None
        if isinstance(v, str):
            cleaned = v.strip().lower()
            if not cleaned:
                return None
            if cleaned not in VALID_VESSEL_CLASSES:
                raise ValueError(f"vessel_class must be one of: {', '.join(VALID_VESSEL_CLASSES)}")
            return cleaned
        raise ValueError("Invalid vessel_class value")


class ForgotPasswordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email_or_phone: str = Field(..., min_length=3, max_length=255)


class ResetPasswordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(..., min_length=6, max_length=255)
    new_password: str = Field(..., min_length=PASSWORD_MIN_LENGTH, max_length=72)

    @field_validator("new_password")
    @classmethod
    def _check_reset_password_strength(cls, v: str) -> str:
        return validate_password_strength(v)


class LocationValidationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    lat: float = Field(..., ge=-90, le=90, allow_inf_nan=False, description="Latitude coordinate to validate")
    lon: float = Field(..., ge=-180, le=180, allow_inf_nan=False, description="Longitude coordinate to validate")
    accuracy_m: Optional[float] = Field(default=None, ge=0, allow_inf_nan=False, description="GPS accuracy in meters")


class LocationValidationResponse(BaseModel):
    lat: float = Field(..., description="Validated latitude")
    lon: float = Field(..., description="Validated longitude")
    inside_india: bool = Field(..., description="Whether coordinates fall within Indian sovereign/EEZ territory")
    is_coastal_supported: bool = Field(..., description="Whether coordinates fall within the supported marine/coastal belt")
    distance_to_coast_km: float = Field(..., description="Shortest geodesic distance to India's coastline in km")
    nearest_coastal_point: Dict[str, Any] = Field(..., description="Coordinates of the nearest coastal boundary point")
    coastal_region: Optional[str] = Field(default=None, description="Identified coastal state or union territory")
    message: str = Field(..., description="Human-readable validation and advisory message")
    intelligence_radius_km: float = Field(default=100.0, description="Active operational intelligence radius in km")
