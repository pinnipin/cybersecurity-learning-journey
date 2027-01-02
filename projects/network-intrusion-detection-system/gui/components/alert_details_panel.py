from PySide6.QtWidgets import QWidget, QLabel, QVBoxLayout, QFormLayout, QGroupBox, QPlainTextEdit
from Pyside6.QtCore import Qt
from models import Alert, BehaviouralAlert, MetricAnomalyResult

class AlertDetailsPanel(QWidget):
    def __init__(self):
        super().__init__()
        heading_label = QLabel("Selected alert details")
        self.presentation_status = QLabel("No alert selected")
        alert_information = QGroupBox("Alert information")
        alert_layout = QFormLayout()
        self.field_values = dict()
        for field in ("alert_id", "detection_type", "rule_id", "severity", "first_seen", "contributing_records"):
            self.field_values[field] = QLabel("-")
        message_label = QLabel("Alert message:")
        self.message_display = QLabel("-")
        self.message_display.setWordWrap(True)
        self.message_display.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.message_display.setTextFormat(Qt.TextFormat.PlainText)
        evidence_label = QLabel("Contributing evidence:")
        self.evidence_display = QPlainTextEdit("-")
        self.evidence_display.setReadOnly(True)
        alert_layout.addRow("Alert ID:", self.field_values["alert_id"])
        alert_layout.addRow("Detection type:", self.field_values["detection_type"])
        alert_layout.addRow("Rule ID:", self.field_values["rule_id"])
        alert_layout.addRow("Severity:", self.field_values["severity"])
        alert_layout.addRow("First seen:", self.field_values["first_seen"])
        alert_layout.addRow("Contributing records:", self.field_values["contributing_records"])
        alert_information.setLayout(alert_layout)
        self.behavioural_information = QGroupBox("Behavioural information")
        self.behavioural_field_values = dict()
        for behavioural_field in ("src_ip", "evaluation_time", "anomaly_magnitude"):
            self.behavioural_field_values[behavioural_field] = QLabel("-")
        metric_label = QLabel("Metric evaluations:")
        self.metric_display = QPlainTextEdit("-")
        self.metric_display.setReadOnly(True)
        behavioural_layout = QVBoxLayout()
        behavioural_form_layout = QFormLayout()
        behavioural_form_layout.addRow("Source IP:", self.behavioural_field_values["src_ip"])
        behavioural_form_layout.addRow("Evaluation time:", self.behavioural_field_values["evaluation_time"])
        behavioural_form_layout.addRow("Anomaly magnitude:", self.behavioural_field_values["anomaly_magnitude"])
        behavioural_layout.addLayout(behavioural_form_layout)
        behavioural_layout.addWidget(metric_label)
        behavioural_layout.addWidget(self.metric_display)
        self.behavioural_information.setLayout(behavioural_layout)
        self.behavioural_information.hide()
        main_layout = QVBoxLayout()
        main_layout.addWidget(heading_label)
        main_layout.addWidget(self.presentation_status)
        main_layout.addWidget(alert_information)
        main_layout.addWidget(message_label)
        main_layout.addWidget(self.message_display)
        main_layout.addWidget(evidence_label)
        main_layout.addWidget(self.evidence_display)
        main_layout.addWidget(self.behavioural_information)
        self.setLayout(main_layout)

    def clear(self) -> None:
        self.presentation_status.setText("No alert selected")
        for value in self.field_values.values():
            value.setText("-")
        self.message_display.setText("-")
        self.evidence_display.setPlainText("-")
        for value in self.behavioural_field_values.values():
            value.setText("-")
        self.metric_display.setPlainText("-")
        self.behavioural_information.hide()

    def _format_metric_result(self, metric_result: MetricAnomalyResult) -> str:
        ...

    def _display_behavioural_information(self, alert: BehaviouralAlert) -> None:
        ...

    def display_alert(self, alert: Alert) -> None:
        self.clear()
        self.presentation_status.setText("Alert selected")
        self.field_values["alert_id"].setText(alert.alert_id if alert.alert_id is not None else "-")
        self.field_values["rule_id"].setText(alert.rule_id)
        self.field_values["severity"].setText(alert.severity)
        self.field_values["first_seen"].setText(alert.first_seen.strftime("%Y-%m-%d %H:%M:%S") + " UTC")
        self.field_values["contributing_records"].setText(f"{len(alert.record_ids):,}")
        self.message_display.setText(alert.message)
        if not alert.record_ids:
            self.evidence_display.setPlainText("No contributing records")
        else:
            self.evidence_display.setPlainText("\n".join(alert.record_ids))
        if not isinstance(alert, BehaviouralAlert):
            self.field_values["detection_type"].setText("Static")
            return
        self.field_values["detection_type"].setText("Behavioural")