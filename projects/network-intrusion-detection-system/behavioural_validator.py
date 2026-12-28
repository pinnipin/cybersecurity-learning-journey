from models import BehaviouralObservation, IOCContext
from datetime import datetime, timedelta
from ipaddress import ip_address

def validate_ioc_context(context: IOCContext) -> None:
    if not isinstance(context, IOCContext):
        raise TypeError("Input context is not a valid IOCContext object")
    if type(context.execution_status) != str:
        raise TypeError("Input execution status is not a valid string")
    if context.execution_status not in ("SUCCESSFUL", "FAILED", "DISABLED"):
        raise ValueError("Input execution status is not recognised")
    if type(context.window_contaminated) != bool:
        raise TypeError("Input window_contaminated is not a valid boolean")
    if context.window_contaminated and context.execution_status != "SUCCESSFUL":
        raise ValueError("Window contaminated set to True while execution status is failed or disabled")

def validate_source_ip(src_ip: str) -> None:
    if type(src_ip) != str:
        raise TypeError("Input source IP is not a valid string")
    try:
        canonicalised = str(ip_address(src_ip))
    except ValueError:
        raise ValueError("Input source IP is not a valid IP address")
    if src_ip != canonicalised:
        raise ValueError("Input source IP is not a canonical IP address")

def validate_observation(observation: BehaviouralObservation) -> None:
    if not isinstance(observation, BehaviouralObservation):
        raise TypeError("Input observation is not a valid BehaviouralObservation object")
    validate_source_ip(observation.src_ip)
    if not isinstance(observation.timestamp, datetime):
        raise TypeError("Input timestamp is not a valid datetime object")
    if observation.timestamp.tzinfo is None:
        raise ValueError("Input timestamp is timezone-naive")
    if observation.timestamp.utcoffset() != timedelta(0):
        raise ValueError("Input timestamp is offset from UTC")
    if type(observation.connection_count) != int:
        raise TypeError("Input connection count is not a valid integer")
    if observation.connection_count <= 0:
        raise ValueError("Input connection count is not positive")
    if type(observation.destination_count) != int:
        raise TypeError("Input destination count is not a valid integer")
    if observation.destination_count <= 0:
        raise ValueError("Input destination count is not positive")
    if observation.destination_count > observation.connection_count:
        raise ValueError("Input destination count is greater than connection count")
    if type(observation.bytes_sent) != int:
        raise TypeError("Input bytes sent is not a valid integer")
    if observation.bytes_sent < 0:
        raise ValueError("Input bytes sent is negative")
    if type(observation.bytes_received) != int:
        raise TypeError("Input bytes received is not a valid integer")
    if observation.bytes_received < 0:
        raise ValueError("Input bytes received is negative")
    if type(observation.packet_count) != int:
        raise TypeError("Input packet count is not a valid integer")
    if observation.packet_count < 0:
        raise ValueError("Input packet count is negative")