import sys
from PySide6.QtWidgets import QApplication, QWidget, QLabel, QPushButton, QVBoxLayout, QMainWindow, QLineEdit, QHBoxLayout, QCheckBox, QSpinBox, QFileDialog, QTabWidget
from PySide6.QtCore import QObject, QThread, Signal, Slot

from config import NIDSConfig, get_default_config
from application.application_execution_models import ApplicationExecutionResult
from application.application_executor import execute_nids
from gui.pages.overview_page import OverviewPage
from gui.pages.records_page import RecordsPage

class AnalysisWorker(QObject):
    finished = Signal()
    message = Signal(str)
    result = Signal(object)
    error = Signal(str)

    def __init__(self, config: NIDSConfig):
        super().__init__()
        self.config = config

    @Slot()
    def run(self) -> None:
        try:
            self.message.emit("Analysis started")
            execution_result = execute_nids(config=self.config)
            self.result.emit(execution_result)
        except Exception as e:
            self.error.emit(f"{type(e).__name__}: {str(e)}")
        finally:
            self.finished.emit()
        

class ExperimentWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.thread = None
        self.worker = None
        self.latest_result: ApplicationExecutionResult | None = None
        self.results_tabs = QTabWidget()
        self.overview_page = OverviewPage()
        self.records_page = RecordsPage()
        alerts_tab = QWidget()
        alerts_layout = QVBoxLayout()
        alerts_placeholder = QLabel("No analysis performed")
        alerts_layout.addWidget(alerts_placeholder)
        alerts_tab.setLayout(alerts_layout)
        findings_tab = QWidget()
        findings_layout = QVBoxLayout()
        findings_placeholder = QLabel("No analysis performed")
        findings_layout.addWidget(findings_placeholder)
        findings_tab.setLayout(findings_layout)
        diagnostics_tab = QWidget()
        diagnostics_layout = QVBoxLayout()
        diagnostics_placeholder = QLabel("No analysis performed")
        diagnostics_layout.addWidget(diagnostics_placeholder)
        diagnostics_tab.setLayout(diagnostics_layout)
        self.results_tabs.addTab(self.overview_page, "Overview")
        self.results_tabs.addTab(self.records_page, "Records")
        self.results_tabs.addTab(alerts_tab, "Alerts")
        self.results_tabs.addTab(findings_tab, "Findings")
        self.results_tabs.addTab(diagnostics_tab, "Diagnostics")
        central_widget = QWidget()
        self.setWindowTitle("NIDS GUI Experiment")
        self.resize(600, 400)
        self.title = QLabel("NIDS GUI Experiment")
        self.statusBar().showMessage("Status: Ready")
        dataset_label = QLabel("Dataset path:")
        self.dataset_input = QLineEdit()
        self.dataset_input.setText("data/network_traffic_v2.csv")
        browse_button = QPushButton("Browse...")
        browse_button.clicked.connect(self.browse)
        dataset_layout = QHBoxLayout()
        dataset_layout.addWidget(dataset_label)
        dataset_layout.addWidget(self.dataset_input)
        dataset_layout.addWidget(browse_button)
        min_observations_label = QLabel("Minimum observations:")
        self.min_observations_input = QSpinBox()
        self.min_observations_input.setRange(1, 10000)
        self.min_observations_input.setValue(30)
        self.behavioural_detection = QCheckBox("Enable behavioural detection")
        self.behavioural_detection.setChecked(True)
        self.behavioural_detection.toggled.connect(self.min_observations_input.setEnabled)
        observations_layout = QHBoxLayout()
        observations_layout.addWidget(min_observations_label)
        observations_layout.addWidget(self.min_observations_input)
        self.run_button = QPushButton("Run analysis")
        self.run_button.clicked.connect(self.run_analysis)
        reset_button = QPushButton("Reset")
        reset_button.clicked.connect(self.reset_status)
        main_layout = QVBoxLayout()
        main_layout.addWidget(self.title)
        main_layout.addLayout(dataset_layout)
        main_layout.addWidget(self.behavioural_detection)
        main_layout.addLayout(observations_layout)
        main_layout.addWidget(self.run_button)
        main_layout.addWidget(reset_button)
        main_layout.addWidget(self.results_tabs, stretch=1)
        central_widget.setLayout(main_layout)
        self.setCentralWidget(central_widget)

    def browse(self):
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Browse...",
            "",
            "CSV Files (*.csv);;All Files (*)"
        )
        if file_path != "":
            self.dataset_input.setText(file_path)

    def _build_config(self) -> NIDSConfig:
        config = get_default_config()
        config.data_file_path = self.dataset_input.text()
        config.behavioural_detection.enabled = self.behavioural_detection.isChecked()
        config.behavioural_detection.min_observations = self.min_observations_input.value()
        return config

    def closeEvent(self, event):
        if self.thread is not None:
            self.statusBar().showMessage("Please wait for analysis to finish before closing.")
            event.ignore()
        else:
            event.accept()

    @Slot(object)
    def receive_result(self, result: ApplicationExecutionResult) -> None:
        self.latest_result = result
        if result.status == "COMPLETED":
            self.statusBar().showMessage("Status: Analysis completed")
        else:
            self.statusBar().showMessage("Status: Analysis failed")
            print(f"Failure stage: {result.failure.stage}")
            print(f"Exception type: {result.failure.exception_type}")
            print(f"Message: {result.failure.message}")
        self.overview_page.display_result(result)
        self.records_page.display_result(result)

    @Slot(str)
    def receive_error(self, message: str) -> None:
        self.statusBar().showMessage("Status: Unexpected analysis error")
        print(message)
        self.overview_page.set_unavailable()
        self.records_page.set_unavailable()

    @Slot()
    def analysis_finished(self) -> None:
        self.run_button.setEnabled(True)
        self.thread = None
        self.worker = None

    @Slot(str)
    def receive_message(self, message: str) -> None:
        print(message)
        self.statusBar().showMessage(f"Status: {message}")
    
    def run_analysis(self):
        if self.thread is not None:
            return
        config = self._build_config()
        self.latest_result = None
        self.overview_page.set_running()
        self.records_page.set_running()
        self.run_button.setEnabled(False)
        self.thread = QThread()
        self.worker = AnalysisWorker(config)
        self.worker.message.connect(self.receive_message)
        self.worker.error.connect(self.receive_error)
        self.worker.result.connect(self.receive_result)
        self.worker.moveToThread(self.thread)
        self.thread.started.connect(self.worker.run)
        self.worker.finished.connect(self.thread.quit)
        self.thread.finished.connect(self.worker.deleteLater)
        self.thread.finished.connect(self.analysis_finished)
        self.thread.finished.connect(self.thread.deleteLater)
        self.thread.start()

    def reset_status(self):
        self.dataset_input.setText("data/network_traffic_v2.csv")
        self.behavioural_detection.setChecked(True)
        self.min_observations_input.setValue(30)
        if self.thread is None:
            self.statusBar().showMessage("Status: Ready")

def main():
    app = QApplication(sys.argv)

    window = ExperimentWindow()
    window.show()

    sys.exit(app.exec())


if __name__ == "__main__":
    main()