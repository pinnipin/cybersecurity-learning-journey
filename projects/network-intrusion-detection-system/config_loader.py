import tomllib

from dataclasses import dataclass, fields, is_dataclass
from config import NIDSConfig, get_default_config


@dataclass(frozen=True)
class ConfigurationLoadResult:
    config: NIDSConfig
    warnings: tuple[str, ...]

def _build_config_path(path: str, key: str) -> str:
    return f"{path}{'.' if path != '' else ''}{key}"

def _validate_override_fields(config: object, overrides: dict, path: str) -> None:
    if isinstance(config, type):
        raise TypeError("Input config is a class, not an instance")
    if not is_dataclass(config):
        raise TypeError("Input config is not a dataclass instance")
    if type(overrides) != dict:
        raise TypeError(f"Input overrides is not a valid dictionary")
    config_fields = {field.name for field in fields(config)}
    for key in overrides:
        if key not in config_fields:
            raise ValueError(f"Unrecognised field {_build_config_path(path, key)} found in overrides")

def _convert_set_override(value: object, path: str, warnings: list[str]) -> object:
    if type(value) != list:
        warnings.append(f"Expected array for field {path}")
        return value
    start_length = len(value)
    try:
        wrapped = {(val, type(val)) for val in value}
        value_set = set(value)
    except TypeError:
        warnings.append(f"Failed conversion for field {path}")
        return value
    else:
        if len(wrapped) != len(value_set):
            warnings.append(f"Cross-type equality in field {path}")
            return value
        if start_length != len(value_set):
            warnings.append(f"Duplicate elements in field {path}. Duplicates removed")
    return value_set

def _apply_overrides(config: object, overrides: dict, path: str, warnings: list[str]) -> None:
    _validate_override_fields(config=config, overrides=overrides, path=path)
    for key, value in overrides.items():
        attribute = getattr(config, key)
        field_path = _build_config_path(path=path, key=key)
        if is_dataclass(attribute):
            if type(value) != dict:
                raise TypeError(f"Expected configuration table for field {field_path}")
            _apply_overrides(config=attribute, overrides=value, path=field_path, warnings=warnings)
        elif type(attribute) == set:
            setattr(config, key, _convert_set_override(value, field_path, warnings))
        else:
            setattr(config, key, value)

def load_config(file_path: str) -> ConfigurationLoadResult:
    with open(file_path, "rb") as f:
        data = tomllib.load(f)
    default = get_default_config()
    warnings = []
    _apply_overrides(config=default, overrides=data, path="", warnings=warnings)
    return ConfigurationLoadResult(config=default, warnings=tuple(warnings))