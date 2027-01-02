from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt

from models import Record, NetworkConnection

class RecordTableModel(QAbstractTableModel):
    def __init__(self):
        super().__init__()
        self._headers = ("Record ID", "Timestamp", "Source IP", "Destination IP", "Source port", "Destination port", "Protocol", "Status")
        self._records: tuple[Record, ...] = ()

    def _get_connection_value(self, connection: NetworkConnection | None, column: int):
        if connection is None:
            return "-"
        match column:
            case 1:
                return connection.timestamp.strftime("%Y-%m-%d %H:%M:%S") + " UTC" if connection.timestamp is not None else "-"
            case 2:
                return connection.src_ip if connection.src_ip is not None else "-"
            case 3:
                return connection.dst_ip if connection.dst_ip is not None else "-"
            case 4:
                return connection.src_port if connection.src_port is not None else "-"
            case 5:
                return connection.dst_port if connection.dst_port is not None else "-"
            case 6:
                return connection.protocol if connection.protocol is not None else "-"

    def _get_display_value(self, record: Record, column: int):
        if not 0 <= column < self.columnCount():
            return
        match column:
            case 0:
                return record.record_id
            case 7:
                if record.connection is None:
                    return "PARSER_FAILED"
                if record.validation_status is None:
                    return "-"
                return record.validation_status
            case _:
                return self._get_connection_value(record.connection, column)

    def rowCount(self, parent=QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self._records)

    def columnCount(self, parent=QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self._headers)

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if index.isValid() and role == Qt.ItemDataRole.DisplayRole:
            return self._get_display_value(self._records[index.row()], index.column())
        return None

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if role != Qt.ItemDataRole.DisplayRole:
            return None
        if orientation == Qt.Orientation.Horizontal:
            return self._headers[section]
        return section + 1

    def set_records(self, records: tuple[Record, ...]) -> None:
        self.beginResetModel()
        self._records = records
        self.endResetModel()

    def get_record(self, row: int) -> Record | None:
        if not 0 <= row < self.rowCount():
            return
        return self._records[row]