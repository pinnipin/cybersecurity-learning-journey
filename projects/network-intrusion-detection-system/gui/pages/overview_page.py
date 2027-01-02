from PySide6.QtWidgets import QWidget, QLabel, QVBoxLayout, QGridLayout, QGroupBox, QProgressBar
from pathlib import Path
from application.application_execution_models import ApplicationExecutionResult

class OverviewPage(QWidget):
    def __init__(self):
        super().__init__()
        heading_label = QLabel("Analysis overview")
        self.presentation_status = QLabel("No analysis performed")
        self.dataset_label = QLabel("Analysed dataset: -")
        traffic_group = QGroupBox("Traffic processing")
        total_records_label = QLabel("Total records")
        self.total_records_value = QLabel("-")
        eligible_records_label = QLabel("Eligible records")
        self.eligible_records_value = QLabel("-")
        traffic_layout = QGridLayout()
        traffic_layout.addWidget(total_records_label, 0, 0)
        traffic_layout.addWidget(self.total_records_value, 1, 0)
        traffic_layout.addWidget(eligible_records_label, 0, 1)
        traffic_layout.addWidget(self.eligible_records_value, 1, 1)
        traffic_group.setLayout(traffic_layout)
        detection_group = QGroupBox("Detection")
        static_alerts_label = QLabel("Static alerts")
        self.static_alerts_value = QLabel("-")
        behavioural_alerts_label = QLabel("Behavioural alerts")
        self.behavioural_alerts_value = QLabel("-")
        self.component_status_values: dict[str, QLabel] = {}
        for component in ("static_detection", "behavioural_detection", "behavioural_alert_generation", "correlation", "assessment", "organisation"):
            self.component_status_values[component] = QLabel("-")
        static_detection_label = QLabel("Static detection")
        behavioural_detection_label = QLabel("Behavioural detection")
        behavioural_alert_generation_label = QLabel("Behavioural alert generation")
        detection_component_statuses = QGridLayout()
        detection_component_statuses.addWidget(static_detection_label, 0, 0)
        detection_component_statuses.addWidget(self.component_status_values["static_detection"], 0, 1)
        detection_component_statuses.addWidget(behavioural_detection_label, 1, 0)
        detection_component_statuses.addWidget(self.component_status_values["behavioural_detection"], 1, 1)
        detection_component_statuses.addWidget(behavioural_alert_generation_label, 2, 0)
        detection_component_statuses.addWidget(self.component_status_values["behavioural_alert_generation"], 2, 1)
        detection_layout = QGridLayout()
        detection_layout.addWidget(static_alerts_label, 0, 0)
        detection_layout.addWidget(self.static_alerts_value, 1, 0)
        detection_layout.addWidget(behavioural_alerts_label, 0, 1)
        detection_layout.addWidget(self.behavioural_alerts_value, 1, 1)
        detection_layout.addLayout(detection_component_statuses, 2, 0, 1, 2)
        detection_group.setLayout(detection_layout)
        correlation_group = QGroupBox("Correlation")
        total_findings_label = QLabel("Total findings")
        self.total_findings_value = QLabel("-")
        correlated_findings_label = QLabel("Correlated findings")
        self.correlated_findings_value = QLabel("-")
        correlation_label = QLabel("Correlation")
        assessment_label = QLabel("Assessment")
        organisation_label = QLabel("Organisation")
        correlated_component_statuses = QGridLayout()
        correlated_component_statuses.addWidget(correlation_label, 0, 0)
        correlated_component_statuses.addWidget(self.component_status_values["correlation"], 0, 1)
        correlated_component_statuses.addWidget(assessment_label, 1, 0)
        correlated_component_statuses.addWidget(self.component_status_values["assessment"], 1, 1)
        correlated_component_statuses.addWidget(organisation_label, 2, 0)
        correlated_component_statuses.addWidget(self.component_status_values["organisation"], 2, 1)
        severity_heading = QLabel("Finding severity distribution")
        self.severity_bars: dict[str, QProgressBar] = {}
        self.severity_values: dict[str, QLabel] = {}
        severity_layout = QGridLayout()
        severity_layout.addWidget(severity_heading, 0, 0, 1, 3)
        for count, severity in enumerate(("CRITICAL", "HIGH", "MEDIUM", "LOW"), start=1):
            severity_label = QLabel(severity.title())
            self.severity_bars[severity] = QProgressBar()
            self.severity_bars[severity].setRange(0, 1)
            self.severity_bars[severity].setValue(0)
            self.severity_bars[severity].setTextVisible(False)
            self.severity_values[severity] = QLabel("-")
            severity_layout.addWidget(severity_label, count, 0)
            severity_layout.addWidget(self.severity_bars[severity], count, 1)
            severity_layout.addWidget(self.severity_values[severity], count, 2)
        correlation_layout = QGridLayout()
        correlation_layout.addWidget(total_findings_label, 0, 0)
        correlation_layout.addWidget(self.total_findings_value, 1, 0)
        correlation_layout.addWidget(correlated_findings_label, 0, 1)
        correlation_layout.addWidget(self.correlated_findings_value, 1, 1)
        correlation_layout.addLayout(correlated_component_statuses, 2, 0, 1, 2)
        correlation_layout.addLayout(severity_layout, 3, 0, 1, 2)
        correlation_group.setLayout(correlation_layout)
        main_layout = QVBoxLayout()
        main_layout.addWidget(heading_label)
        main_layout.addWidget(self.presentation_status)
        main_layout.addWidget(self.dataset_label)
        main_layout.addWidget(traffic_group)
        main_layout.addWidget(detection_group)
        main_layout.addWidget(correlation_group)
        main_layout.addStretch()
        self.setLayout(main_layout)

    def _format_count(self, count: int, status: str) -> str:
        if status in ("COMPLETED", "PARTIAL"):
            return f"{count:,}"
        elif status == "DISABLED":
            return "0"
        return "-"

    def _set_component_status(self, component: str, status: str) -> None:
        label = self.component_status_values[component]
        label.setText(status)
        colours = {
            "COMPLETED": "#16a34a",
            "PARTIAL": "#d97706",
            "FAILED": "#dc2626",
            "DISABLED": "#808080",
            "SKIPPED": "#808080",
        }
        if status in colours:
            label.setStyleSheet(f"color: {colours[status]};")
        else:
            label.setStyleSheet("")

    def _clear_values(self) -> None:
        self.dataset_label.setToolTip("")
        self.dataset_label.setText("Analysed dataset: -")
        self.total_records_value.setText("-")
        self.eligible_records_value.setText("-")
        self.static_alerts_value.setText("-")
        self.behavioural_alerts_value.setText("-")
        self.total_findings_value.setText("-")
        self.correlated_findings_value.setText("-")
        for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            self.severity_bars[severity].setRange(0, 1)
            self.severity_bars[severity].setValue(0)
            self.severity_values[severity].setText("-")
        for component in self.component_status_values:
            self._set_component_status(component, "-")

    def set_running(self) -> None:
        self._clear_values()
        self.presentation_status.setText("Analysis running")

    def set_unavailable(self) -> None:
        self._clear_values()
        self.presentation_status.setText("Analytical results unavailable")

    def display_result(self, result: ApplicationExecutionResult) -> None:
        if result.status == "FAILED":
            self.set_unavailable()
            return
        component_statuses = {"static_detection": result.detection_statistics['execution']['status'],
                              "behavioural_detection": result.behavioural_statistics['execution']['detection_status'],
                              "behavioural_alert_generation": result.behavioural_statistics['execution']['alert_generation_status'],
                              "correlation": result.correlation_statistics['execution']['correlation_status'],
                              "assessment": result.correlation_statistics['execution']['assessment_status'],
                              "organisation": result.correlation_statistics['execution']['organisation_status']}
        for component in self.component_status_values:
            self._set_component_status(component, component_statuses[component])
        dataset_path = result.config.data_file_path
        self.dataset_label.setText(f"Analysed dataset: {Path(dataset_path).name}")
        self.dataset_label.setToolTip(dataset_path)
        self.total_records_value.setText(f"{result.processing_statistics['ingestion']['total_records']:,}")
        self.eligible_records_value.setText(f"{result.processing_statistics['eligibility']['eligible_records']:,}")
        self.static_alerts_value.setText(self._format_count(result.detection_statistics['alerts']['total'], component_statuses["static_detection"]))
        self.behavioural_alerts_value.setText(self._format_count(result.behavioural_statistics['alerts']['total'], component_statuses["behavioural_alert_generation"]))
        self.total_findings_value.setText(self._format_count(result.correlation_statistics['findings']['total_findings'], component_statuses["correlation"]))
        self.correlated_findings_value.setText(self._format_count(result.correlation_statistics['findings']['correlated_findings'], component_statuses["correlation"]))
        assessment_results = result.correlation_statistics["assessment"]
        total = assessment_results["assessed_findings"]
        status = component_statuses["assessment"]
        for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            if status in ("COMPLETED", "PARTIAL"):
                self.severity_bars[severity].setRange(0, max(1, total))
                self.severity_bars[severity].setValue(assessment_results['by_severity'][severity])
            else:
                self.severity_bars[severity].setRange(0, 1)
                self.severity_bars[severity].setValue(0)
            severity_count = self._format_count(assessment_results['by_severity'][severity], status)
            self.severity_values[severity].setText(severity_count)
        self.presentation_status.setText("Analysis completed")