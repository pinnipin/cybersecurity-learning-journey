from ipaddress import ip_address
from PySide6.QtCore import QSortFilterProxyModel, QModelIndex

from models import Record

class RecordProxyModel(QSortFilterProxyModel):
    def __init__(self):
        super().__init__()
        self._source_ip_filter: str = ""
        self._destination_ip_filter: str = ""
        self._protocol_filter: str = ""
        self._status_filter: str = ""

    def _get_processing_status(self, record: Record) -> str:
        if record.connection is None:
            return "PARSER_FAILED"
        if record.validation_status is None:
            return "-"
        return record.validation_status


    def _get_record_id_key(self, record_id: str) -> tuple:
        dataset, number = record_id.rsplit(":", 1)
        return (dataset, int(number))

    def _get_ip_key(self, address: str | None) -> tuple:
        try:
            address_object = ip_address(address)
        except ValueError:
            return (2, 0)
        if address_object.version == 4:
            return (0, int(address_object))
        if address_object.version == 6:
            return (1, int(address_object))
        
    def _get_port_key(self, port: int | None) -> tuple:
        if port is None:
            return (1, 0)
        return (0, port)

    def _get_sort_key(self, record: Record, column: int) -> tuple:
        match column:
            case 0:
                return self._get_record_id_key(record.record_id)
            case 1:
                if record.connection is None:
                    return (1, 0)
                if record.connection.timestamp is None:
                    return (1, 0)
                return (0, record.connection.timestamp)
            case 2:
                if record.connection is None:
                    return (2, 0)
                return self._get_ip_key(record.connection.src_ip)
            case 3:
                if record.connection is None:
                    return (2, 0)
                return self._get_ip_key(record.connection.dst_ip)
            case 4:
                if record.connection is None:
                    return (1, 0)
                return self._get_port_key(record.connection.src_port)
            case 5:
                if record.connection is None:
                    return (1, 0)
                return self._get_port_key(record.connection.dst_port)
            case 6:
                if record.connection is None:
                    return (1, 0)
                if record.connection.protocol is None:
                    return (1, 0)
                return (0, record.connection.protocol)
            case 7:
                return (self._get_processing_status(record),)

    def lessThan(self, left: QModelIndex, right: QModelIndex) -> bool:
        if not left.isValid() or not right.isValid():
            return False
        table_model = self.sourceModel()
        if table_model is None:
            return False
        left_record = table_model.get_record(left.row())
        right_record = table_model.get_record(right.row())
        if left_record is None or right_record is None:
            return False
        left_key = self._get_sort_key(left_record, left.column())
        right_key = self._get_sort_key(right_record, right.column())
        return left_key < right_key

    def set_filters(self, source_ip: str, destination_ip: str, protocol: str, status: str) -> None:
        self.beginFilterChange()
        self._source_ip_filter = source_ip.strip().lower()
        self._destination_ip_filter = destination_ip.strip().lower()
        self._protocol_filter = protocol.strip().upper()
        self._status_filter = status.strip().upper()
        self.endFilterChange(QSortFilterProxyModel.Direction.Rows)

    def clear_filters(self) -> None:
        self.set_filters("", "", "", "")

    def filterAcceptsRow(self, source_row: int, source_parent: QModelIndex) -> bool:
        if source_parent.isValid():
            return False
        table_model = self.sourceModel()
        if table_model is None:
            return False
        record = table_model.get_record(source_row)
        if record is None:
            return False
        if self._status_filter != "" and self._get_processing_status(record).strip().upper() != self._status_filter:
            return False
        if self._source_ip_filter != "" and (record.connection is None or record.connection.src_ip is None or self._source_ip_filter not in record.connection.src_ip.strip().lower()):
            return False
        if self._destination_ip_filter != "" and (record.connection is None or record.connection.dst_ip is None or self._destination_ip_filter not in record.connection.dst_ip.strip().lower()):
            return False
        if self._protocol_filter != "" and (record.connection is None or record.connection.protocol is None or record.connection.protocol.strip().upper() != self._protocol_filter):
            return False
        return True