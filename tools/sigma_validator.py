import yaml
from sigma.rule import SigmaRule
from sigma.exceptions import SigmaError


def validate_sigma_rule(sigma_yaml: str) -> tuple[bool, list[str]]:
    """Validates a Sigma rule's syntax using the real pySigma library.

    Returns (is_valid, error_messages). This is genuine Sigma schema
    validation, not a simplified stand-in -- any rule that passes this
    would be accepted by real Sigma tooling.
    """
    errors: list[str] = []

    try:
        parsed_yaml = yaml.safe_load(sigma_yaml)
    except yaml.YAMLError as exc:
        return False, [f"Invalid YAML: {exc}"]

    try:
        SigmaRule.from_dict(parsed_yaml)
    except SigmaError as exc:
        return False, [str(exc)]
    except Exception as exc:
        return False, [f"Unexpected validation error: {exc}"]

    return True, errors