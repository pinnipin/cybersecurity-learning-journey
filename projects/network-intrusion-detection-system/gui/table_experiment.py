import sys

from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt
from PySide6.QtWidgets import QApplication, QTableView, QWidget, QVBoxLayout, QPushButton

class ExperimentalTableModel(QAbstractTableModel):
    def __init__(self):
        super().__init__()
        self._headers = ("Record ID", "Protocol", "Packets")

        self._rows = [
            ("REC-001", "TCP", 12),
            ("REC-002", "UDP", 8),
            ("REC-003", "ICMP", 4),
        ]

    def rowCount(self, parent=QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self._rows)

    def columnCount(self, parent=QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self._headers)

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if index.isValid() and role == Qt.ItemDataRole.DisplayRole:
            return self._rows[index.row()][index.column()]
        return None

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if role != Qt.ItemDataRole.DisplayRole:
            return None
        if orientation == Qt.Orientation.Horizontal:
            return self._headers[section]
        return section + 1

    def set_rows(self, rows: list[tuple]) -> None:
        self.beginResetModel()
        self._rows = rows
        self.endResetModel()

def load_alternative_records(model):
    model.set_rows([
    ("REC-004", "TCP", 25),
    ("REC-005", "UDP", 16),
    ("REC-006", "TCP", 42),
    ("REC-007", "ICMP", 6),
    ("REC-008", "UDP", 19),
])

def clear_records(model):
    model.set_rows([])

def restore_records(model):
    model.set_rows([
            ("REC-001", "TCP", 12),
            ("REC-002", "UDP", 8),
            ("REC-003", "ICMP", 4),
        ])

def main():
    app = QApplication(sys.argv)

    window = QWidget()
    model = ExperimentalTableModel()
    alternative_records_button = QPushButton("Load alternative records")
    alternative_records_button.clicked.connect(lambda: load_alternative_records(model))
    clear_records_button = QPushButton("Clear records")
    clear_records_button.clicked.connect(lambda: clear_records(model))
    restore_records_button = QPushButton("Restore records")
    restore_records_button.clicked.connect(lambda: restore_records(model))
    main_layout = QVBoxLayout()
    view = QTableView()
    view.setModel(model)
    main_layout.addWidget(view)
    main_layout.addWidget(alternative_records_button)
    main_layout.addWidget(clear_records_button)
    main_layout.addWidget(restore_records_button)
    window.setLayout(main_layout)
    window.setWindowTitle("Table Model Experiment")
    window.resize(600, 300)
    window.show()

    sys.exit(app.exec())


if __name__ == "__main__":
    main()