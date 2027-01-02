from PySide6.QtWidgets import QWidget, QLabel, QVBoxLayout, QFormLayout, QGroupBox, QPlainTextEdit
from models import Record, ValidationIssue

class RecordDetailsPanel(QWidget):
    def __init__(self):
        super().__init__()
        heading_label = QLabel("Selected record details")
        self.presentation_status = QLabel("No record selected")
        self.field_values = dict()
        for field in ("record_id", "processing_status", "timestamp", "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "packet_count", "bytes_sent", "bytes_received", "duration", "connection_state"):
            self.field_values[field] = QLabel("-")
        record_information = QGroupBox("Record information")
        record_layout = QFormLayout()
        record_layout.addRow("Record ID:", self.field_values["record_id"])
        record_layout.addRow("Processing status:", self.field_values["processing_status"])
        record_information.setLayout(record_layout)
        connection_information = QGroupBox("Connection information")
        connection_layout = QFormLayout()
        connection_layout.addRow("Timestamp:", self.field_values["timestamp"])
        connection_layout.addRow("Source IP:", self.field_values["src_ip"])
        connection_layout.addRow("Destination IP:", self.field_values["dst_ip"])
        connection_layout.addRow("Source port:", self.field_values["src_port"])
        connection_layout.addRow("Destination port:", self.field_values["dst_port"])
        connection_layout.addRow("Protocol:", self.field_values["protocol"])
        connection_layout.addRow("Packet count:", self.field_values["packet_count"])
        connection_layout.addRow("Bytes sent:", self.field_values["bytes_sent"])
        connection_layout.addRow("Bytes received:", self.field_values["bytes_received"])
        connection_layout.addRow("Duration:", self.field_values["duration"])
        connection_layout.addRow("Connection state:", self.field_values["connection_state"])
        connection_information.setLayout(connection_layout)
        processing_issues = QGroupBox("Processing issues")
        self.issues_display = QPlainTextEdit()
        self.issues_display.setReadOnly(True)
        self.issues_display.setPlainText("No record selected")
        processing_issues_layout = QVBoxLayout()
        processing_issues_layout.addWidget(self.issues_display)
        processing_issues.setLayout(processing_issues_layout)
        main_layout = QVBoxLayout()
        main_layout.addWidget(heading_label)
        main_layout.addWidget(self.presentation_status)
        main_layout.addWidget(record_information)
        main_layout.addWidget(connection_information)
        main_layout.addWidget(processing_issues)
        self.setLayout(main_layout)

    def _format_issue(self, issue: ValidationIssue) -> str:
        lines = []
        lines.append(f"Severity: {issue.severity}")
        lines.append(f"Field: {issue.field}")
        lines.append(f"Code: {issue.code}")
        lines.append(f"Message: {issue.message}")
        return "\n".join(lines)

    def _display_issues(self, record: Record) -> None:
        lines = []
        lines.append("PARSER ISSUES")
        if record.parser_issues == []:
            lines.append("No parser issues recorded")
            lines.append("")
        else:
            for issue in record.parser_issues:
                lines.append(self._format_issue(issue))
                lines.append("")
        lines.append("VALIDATION ISSUES")
        if record.connection is None:
            lines.append("Validation was not performed")
        elif record.validation_issues is None:
            lines.append("Validation results unavailable")
        elif record.validation_issues == []:
            lines.append("No validation issues recorded")
        else:
            for issue in record.validation_issues:
                lines.append(self._format_issue(issue))
                lines.append("")
        self.issues_display.setPlainText("\n".join(lines))

    def clear(self) -> None:
        for label in self.field_values.values():
            label.setText("-")
        self.presentation_status.setText("No record selected")
        self.issues_display.setPlainText("No record selected")

    def display_record(self, record: Record) -> None:
        self.clear()
        self.presentation_status.setText("Record selected")
        self.field_values["record_id"].setText(record.record_id)
        self._display_issues(record)
        if record.connection is None:
            self.field_values["processing_status"].setText("PARSER_FAILED")
            return
        self.field_values["processing_status"].setText(record.validation_status if record.validation_status is not None else "-")
        self.field_values["timestamp"].setText(record.connection.timestamp.strftime("%Y-%m-%d %H:%M:%S") + " UTC")
        self.field_values["src_ip"].setText(record.connection.src_ip)
        self.field_values["dst_ip"].setText(record.connection.dst_ip)
        self.field_values["src_port"].setText(str(record.connection.src_port) if record.connection.src_port is not None else "-")
        self.field_values["dst_port"].setText(str(record.connection.dst_port) if record.connection.dst_port is not None else "-")
        self.field_values["protocol"].setText(record.connection.protocol)
        self.field_values["packet_count"].setText(f"{record.connection.packet_count:,}")
        self.field_values["bytes_sent"].setText(f"{record.connection.bytes_sent:,}")
        self.field_values["bytes_received"].setText(f"{record.connection.bytes_received:,}")
        self.field_values["duration"].setText(f"{record.connection.duration} seconds")
        self.field_values["connection_state"].setText(record.connection.connection_state)