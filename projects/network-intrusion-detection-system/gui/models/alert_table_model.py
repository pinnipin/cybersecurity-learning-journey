from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt

from models import Alert, BehaviouralAlert

class AlertTableModel(QAbstractTableModel):
    def __init__(self):
        super().__init__()
        self._headers = ("Alert ID", "Detection type", "Rule ID", "Severity", "First seen", "Contributing records")
        self._alerts: tuple[Alert, ...] = ()

    def _get_detection_type(self, alert: Alert) -> str:
        if isinstance(alert, BehaviouralAlert):
            return "Behavioural"
        return "Static"

    def _get_display_value(self, alert: Alert, column: int):
        if not 0 <= column < self.columnCount():
            return
        match column:
            case 0:
                return alert.alert_id if alert.alert_id is not None else "-"
            case 1:
                return self._get_detection_type(alert)
            case 2:
                return alert.rule_id
            case 3:
                return alert.severity
            case 4:
                return alert.first_seen.strftime("%Y-%m-%d %H:%M:%S") + " UTC"
            case 5:
                return len(alert.record_ids)

    def rowCount(self, parent=QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self._alerts)

    def columnCount(self, parent=QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self._headers)

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if index.isValid() and role == Qt.ItemDataRole.DisplayRole:
            return self._get_display_value(self._alerts[index.row()], index.column())
        return None

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if role != Qt.ItemDataRole.DisplayRole:
            return None
        if orientation == Qt.Orientation.Horizontal:
            return self._headers[section]
        return section + 1

    def set_alerts(self, alerts: tuple[Alert, ...]) -> None:
        self.beginResetModel()
        self._alerts = alerts
        self.endResetModel()

    def get_alert(self, row: int) -> Alert | None:
        if not 0 <= row < self.rowCount():
            return
        return self._alerts[row]