from PySide6.QtWidgets import QWidget, QLabel, QVBoxLayout, QTableView, QAbstractItemView, QScrollArea, QSplitter, QLineEdit, QComboBox, QPushButton, QGroupBox, QGridLayout
from PySide6.QtCore import Qt
from pathlib import Path
from application.application_execution_models import ApplicationExecutionResult
from gui.models.record_table_model import RecordTableModel
from gui.models.record_proxy_model import RecordProxyModel
from gui.components.record_details_panel import RecordDetailsPanel

class RecordsPage(QWidget):
    def __init__(self):
        super().__init__()
        self._results_available: bool = False
        heading_label = QLabel("Traffic records")
        self.presentation_status = QLabel("No analysis performed")
        source_ip_label = QLabel("Source IP")
        self.source_ip_filter = QLineEdit()
        self.source_ip_filter.setPlaceholderText("Any source IP")
        destination_ip_label = QLabel("Destination IP")
        self.destination_ip_filter = QLineEdit()
        self.destination_ip_filter.setPlaceholderText("Any destination IP")
        protocol_filter_label = QLabel("Protocol")
        self.protocol_filter = QComboBox()
        self.protocol_filter.addItem("All protocols", "")
        self.protocol_filter.addItem("TCP", "TCP")
        self.protocol_filter.addItem("UDP", "UDP")
        self.protocol_filter.addItem("ICMP", "ICMP")
        status_filter_label = QLabel("Processing status")
        self.status_filter = QComboBox()
        self.status_filter.addItem("All statuses", "")
        self.status_filter.addItem("Valid", "VALID")
        self.status_filter.addItem("Warning", "WARNING")
        self.status_filter.addItem("Invalid", "INVALID")
        self.status_filter.addItem("Parser failed", "PARSER_FAILED")
        self.status_filter.addItem("Unavailable", "-")
        clear_filters_button = QPushButton("Clear filters")
        record_filters = QGroupBox("Record filters")
        record_filter_layout = QGridLayout()
        record_filter_layout.addWidget(source_ip_label, 0, 0)
        record_filter_layout.addWidget(self.source_ip_filter, 1, 0)
        record_filter_layout.addWidget(destination_ip_label, 0, 1)
        record_filter_layout.addWidget(self.destination_ip_filter, 1, 1)
        record_filter_layout.addWidget(protocol_filter_label, 2, 0)
        record_filter_layout.addWidget(self.protocol_filter, 3, 0)
        record_filter_layout.addWidget(status_filter_label, 2, 1)
        record_filter_layout.addWidget(self.status_filter, 3, 1)
        record_filter_layout.addWidget(clear_filters_button, 4, 1)
        record_filters.setLayout(record_filter_layout)
        self.table_model = RecordTableModel()
        self.proxy_model = RecordProxyModel()
        self.proxy_model.setSourceModel(self.table_model)
        self.view = QTableView()
        self.view.setModel(self.proxy_model)
        self.view.setSortingEnabled(True)
        self.proxy_model.sort(-1)
        self.view.selectionModel().selectionChanged.connect(self._handle_selection_changed)
        self.view.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.view.setAlternatingRowColors(True)
        self.view.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.view.verticalHeader().hide()
        self.view.setColumnWidth(0, 180)
        self.view.setColumnWidth(1, 190)
        self.view.setColumnWidth(2, 140)
        self.view.setColumnWidth(3, 140)
        self.view.setColumnWidth(4, 100)
        self.view.setColumnWidth(5, 110)
        self.view.setColumnWidth(6, 80)
        self.view.setColumnWidth(7, 120)
        self.details_panel = RecordDetailsPanel()
        scroll_area = QScrollArea()
        scroll_area.setWidget(self.details_panel)
        scroll_area.setWidgetResizable(True)
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(self.view)
        splitter.addWidget(scroll_area)
        splitter.setSizes([600, 400])
        self.source_ip_filter.textChanged.connect(self._apply_filters)
        self.destination_ip_filter.textChanged.connect(self._apply_filters)
        self.protocol_filter.currentIndexChanged.connect(self._apply_filters)
        self.status_filter.currentIndexChanged.connect(self._apply_filters)
        clear_filters_button.clicked.connect(self._clear_filters)
        main_layout = QVBoxLayout()
        main_layout.addWidget(heading_label)
        main_layout.addWidget(self.presentation_status)
        main_layout.addWidget(record_filters)
        main_layout.addWidget(splitter, stretch=1)
        self.setLayout(main_layout)

    def set_running(self):
        self._results_available = False
        self.table_model.set_records(())
        self.presentation_status.setText("Analysis running")
        self.details_panel.clear()

    def set_unavailable(self):
        self._results_available = False
        self.table_model.set_records(())
        self.presentation_status.setText("Analytical records unavailable")
        self.details_panel.clear()

    def _handle_selection_changed(self) -> None:
        selected = self.view.selectionModel().selectedRows()
        if not selected:
            self.details_panel.clear()
            return
        proxy_index = selected[0]
        source_index = self.proxy_model.mapToSource(proxy_index)
        if not source_index.isValid():
            self.details_panel.clear()
            return
        row_number = source_index.row()
        record = self.table_model.get_record(row_number)
        if record is None:
            self.details_panel.clear()
            return
        self.details_panel.display_record(record)

    def _update_record_count(self) -> None:
        if self._results_available:
            self.presentation_status.setText(f"{self.proxy_model.rowCount():,} of {self.table_model.rowCount():,} records displayed")

    def display_result(self, result: ApplicationExecutionResult) -> None:
        if result.status == "FAILED":
            self.set_unavailable()
            return
        if result.records is None:
            self.set_unavailable()
            return
        self.details_panel.clear()
        self.table_model.set_records(result.records)
        self._results_available = True
        self._update_record_count()

    def _apply_filters(self) -> None:
        self.proxy_model.set_filters(self.source_ip_filter.text(), self.destination_ip_filter.text(), self.protocol_filter.currentData(), self.status_filter.currentData())
        self._update_record_count()

    def _clear_filters(self) -> None:
        try:
            self.source_ip_filter.blockSignals(True)
            self.destination_ip_filter.blockSignals(True)
            self.protocol_filter.blockSignals(True)
            self.status_filter.blockSignals(True)
            self.source_ip_filter.clear()
            self.destination_ip_filter.clear()
            self.protocol_filter.setCurrentIndex(0)
            self.status_filter.setCurrentIndex(0)
        finally:
            self.source_ip_filter.blockSignals(False)
            self.destination_ip_filter.blockSignals(False)
            self.protocol_filter.blockSignals(False)
            self.status_filter.blockSignals(False)
        self._apply_filters()