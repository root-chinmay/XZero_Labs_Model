"""Schema, type, range, and redirect-state validation for extracted feature rows."""

import math
from dataclasses import dataclass

from feature_extractor.schema import FEATURE_NAMES_69, FEATURE_SPECS, VALID_REDIRECT_STATUSES


@dataclass(frozen=True)
class ValidationResult:
    valid: bool
    errors: tuple[str, ...]


def validate_feature_row(features: dict, metadata: dict) -> ValidationResult:
    """Validate a single extracted 69-feature dictionary and its metadata."""
    errors: list[str] = []

    keys = tuple(features.keys())
    if keys != FEATURE_NAMES_69:
        missing = [k for k in FEATURE_NAMES_69 if k not in features]
        extra = [k for k in features if k not in FEATURE_SPECS]
        if missing:
            errors.append(f"Missing features: {missing[:5]}")
        if extra:
            errors.append(f"Unexpected features: {extra[:5]}")
        if not missing and not extra:
            errors.append("Feature ordering does not match FEATURE_NAMES_69")

    for name in FEATURE_NAMES_69:
        if name not in features:
            continue
        spec = FEATURE_SPECS[name]
        val = features[name]

        if val is None:
            if not spec.nullable:
                errors.append(f"{name}: unexpected None for non-nullable feature")
            continue

        if isinstance(val, bool):
            errors.append(f"{name}: bool value not allowed (expected {spec.dtype})")
            continue

        if spec.dtype == "int" and not isinstance(val, int):
            errors.append(f"{name}: expected int, got {type(val).__name__}")
            continue
        if spec.dtype == "float" and not isinstance(val, (int, float)):
            errors.append(f"{name}: expected float, got {type(val).__name__}")
            continue

        fval = float(val)
        if math.isnan(fval) or math.isinf(fval):
            errors.append(f"{name}: NaN or Inf detected")
            continue

        if fval < spec.min_value:
            errors.append(f"{name}: value {fval} < min {spec.min_value}")
        if spec.max_value is not None and fval > spec.max_value:
            errors.append(f"{name}: value {fval} > max {spec.max_value}")

    r_status = metadata.get("redirect_status")
    if r_status not in VALID_REDIRECT_STATUSES:
        errors.append(f"Invalid redirect_status: {r_status!r}")

    return ValidationResult(valid=(len(errors) == 0), errors=tuple(errors))
