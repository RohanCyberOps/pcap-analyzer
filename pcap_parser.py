#!/usr/bin/env python3
"""
PCAP File Parser with GUI - Extracts detailed packet-level information
Author: Network Security Analyst
Version: 2.0
Dependencies: scapy, pandas, tqdm, PyQt5 (for GUI)
"""

import sys
import json
import csv
import os
from datetime import datetime
from collections import defaultdict
import warnings
from typing import Dict, List, Optional, Any, Tuple
from pathlib import Path

# Suppress Scapy warnings for cleaner output
warnings.filterwarnings("ignore", category=RuntimeWarning)

try:
    from scapy.all import PcapReader, IP, TCP, UDP, ICMP, Raw, Ether
    from scapy.layers.inet6 import IPv6
except ImportError:
    print("Error: Scapy library not found. Install with: pip install scapy")
    sys.exit(1)

# Optional imports for enhanced functionality
try:
    import pandas as pd

    PANDAS_AVAILABLE = True
except ImportError:
    PANDAS_AVAILABLE = False
    print("Note: pandas not installed. CSV/DataFrame output disabled.")

try:
    from tqdm import tqdm

    TQDM_AVAILABLE = True
except ImportError:
    TQDM_AVAILABLE = False

try:
    from PyQt5.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout,
                                 QHBoxLayout, QPushButton, QLabel, QTextEdit,
                                 QFileDialog, QComboBox, QSpinBox, QCheckBox,
                                 QProgressBar, QTableWidget, QTableWidgetItem,
                                 QTabWidget, QGroupBox, QSplitter, QMessageBox,
                                 QHeaderView, QListWidget, QListWidgetItem,
                                 QTreeWidget, QTreeWidgetItem, QStyleFactory)
    from PyQt5.QtCore import Qt, QThread, pyqtSignal, QTimer
    from PyQt5.QtGui import QFont, QColor, QPalette

    GUI_AVAILABLE = True
except ImportError:
    GUI_AVAILABLE = False
    print("Note: PyQt5 not installed. GUI mode disabled.")


class PCAPParser:
    """Main class for parsing PCAP/PCAPNG files and extracting packet information."""

    def __init__(self, pcap_file: str, verbose: bool = False):
        """
        Initialize the PCAP parser.

        Args:
            pcap_file: Path to the PCAP/PCAPNG file
            verbose: Enable verbose output for debugging
        """
        self.pcap_file = pcap_file
        self.verbose = verbose
        self.packets_data = []
        self.stats = defaultdict(int)

        # Validate file existence
        try:
            with open(pcap_file, 'rb') as f:
                pass
        except FileNotFoundError:
            raise FileNotFoundError(f"PCAP file not found: {pcap_file}")
        except PermissionError:
            raise PermissionError(f"Permission denied: {pcap_file}")

    def _extract_packet_info(self, packet) -> Optional[Dict[str, Any]]:
        """
        Extract information from a single packet.

        Args:
            packet: Scapy packet object

        Returns:
            Dictionary with packet information or None if packet is malformed
        """
        packet_info = {
            'timestamp': None,
            'source_ip': None,
            'destination_ip': None,
            'source_port': None,
            'destination_port': None,
            'protocol': None,
            'packet_length': None,
            'payload': None,
            'payload_hex': None,
            'eth_src': None,
            'eth_dst': None,
            'ttl': None,
            'flags': None,
            'window_size': None,
            'sequence_number': None,
            'acknowledgment_number': None,
            'packet_number': self.stats['packets_processed'] + 1
        }

        try:
            # Extract timestamp
            if hasattr(packet, 'time'):
                packet_info['timestamp'] = datetime.fromtimestamp(float(packet.time)).isoformat()

            # Extract packet length
            packet_info['packet_length'] = len(packet)

            # Extract Ethernet layer information
            if Ether in packet:
                packet_info['eth_src'] = packet[Ether].src
                packet_info['eth_dst'] = packet[Ether].dst

            # Extract IP layer information (IPv4 or IPv6)
            if IP in packet:
                ip_layer = packet[IP]
                packet_info['source_ip'] = ip_layer.src
                packet_info['destination_ip'] = ip_layer.dst
                packet_info['ttl'] = ip_layer.ttl
                packet_info['protocol'] = ip_layer.proto

                # Map protocol number to name
                proto_map = {6: 'TCP', 17: 'UDP', 1: 'ICMP'}
                packet_info['protocol'] = proto_map.get(ip_layer.proto, f"Proto_{ip_layer.proto}")

            elif IPv6 in packet:
                ipv6_layer = packet[IPv6]
                packet_info['source_ip'] = ipv6_layer.src
                packet_info['destination_ip'] = ipv6_layer.dst
                packet_info['protocol'] = 'IPv6'

            # Extract transport layer information (TCP/UDP)
            if TCP in packet:
                tcp_layer = packet[TCP]
                packet_info['source_port'] = tcp_layer.sport
                packet_info['destination_port'] = tcp_layer.dport
                packet_info['flags'] = str(tcp_layer.flags)
                packet_info['window_size'] = tcp_layer.window
                packet_info['sequence_number'] = tcp_layer.seq
                packet_info['acknowledgment_number'] = tcp_layer.ack
                packet_info['protocol'] = 'TCP'

            elif UDP in packet:
                udp_layer = packet[UDP]
                packet_info['source_port'] = udp_layer.sport
                packet_info['destination_port'] = udp_layer.dport
                packet_info['protocol'] = 'UDP'

            elif ICMP in packet:
                packet_info['protocol'] = 'ICMP'

            # Extract payload (if available)
            if Raw in packet:
                raw_payload = bytes(packet[Raw].load)
                packet_info['payload'] = raw_payload
                # Limit hex representation for display purposes
                packet_info['payload_hex'] = raw_payload.hex()[:200] + '...' if len(
                    raw_payload.hex()) > 200 else raw_payload.hex()

                # Attempt to decode as UTF-8 if it looks like text
                try:
                    decoded = raw_payload.decode('utf-8', errors='ignore')
                    if len(decoded) > 0 and any(c.isprintable() for c in decoded[:100]):
                        packet_info['payload_decoded'] = decoded[:500]  # Truncate for readability
                except:
                    pass

            self.stats['packets_processed'] += 1
            self.stats[f"protocol_{packet_info['protocol']}"] += 1

            return packet_info

        except Exception as e:
            self.stats['malformed_packets'] += 1
            if self.verbose:
                print(f"Warning: Failed to parse packet - {str(e)}")
            return None

    def parse(self, max_packets: Optional[int] = None, progress_callback=None) -> List[Dict[str, Any]]:
        """
        Parse the PCAP file and extract packet information.

        Args:
            max_packets: Maximum number of packets to parse (None for all)
            progress_callback: Callback function for progress updates

        Returns:
            List of dictionaries containing packet information
        """
        if self.verbose:
            print(f"Starting PCAP parsing: {self.pcap_file}")
            print("-" * 50)

        packets_processed = 0
        total_packets = self._estimate_packet_count() if max_packets is None else max_packets

        try:
            # Use PcapReader for memory-efficient iteration
            reader = PcapReader(self.pcap_file)

            # Wrap reader with tqdm for progress bar if available and no GUI callback
            if TQDM_AVAILABLE and not self.verbose and progress_callback is None:
                reader = tqdm(reader, desc="Processing packets", unit="packets", total=total_packets)

            for packet in reader:
                try:
                    packet_info = self._extract_packet_info(packet)
                    if packet_info:
                        self.packets_data.append(packet_info)
                        packets_processed += 1

                        # Call progress callback if provided (for GUI)
                        if progress_callback:
                            progress = int((packets_processed / total_packets) * 100) if total_packets > 0 else 0
                            progress_callback(progress, packets_processed, packet_info)

                        # Print first few packets if verbose
                        if self.verbose and packets_processed <= 5:
                            print(f"Packet {packets_processed}: {packet_info.get('source_ip', 'N/A')} → "
                                  f"{packet_info.get('destination_ip', 'N/A')} "
                                  f"({packet_info.get('protocol', 'N/A')})")

                    # Check if we've reached the maximum packet limit
                    if max_packets and packets_processed >= max_packets:
                        if self.verbose:
                            print(f"Reached maximum packet limit: {max_packets}")
                        break

                except Exception as e:
                    self.stats['processing_errors'] += 1
                    if self.verbose:
                        print(f"Error processing packet: {str(e)}")
                    continue

            reader.close()

        except Exception as e:
            print(f"Fatal error reading PCAP file: {str(e)}")
            return self.packets_data

        # Update final stats
        self.stats['total_packets_found'] = packets_processed

        if self.verbose:
            # Print summary statistics
            print(f"\nParsing completed!")
            print(f"Total packets processed: {self.stats['packets_processed']}")
            print(f"Malformed packets: {self.stats.get('malformed_packets', 0)}")
            print(f"Processing errors: {self.stats.get('processing_errors', 0)}")

            # Protocol breakdown
            print("\nProtocol Breakdown:")
            for key, value in self.stats.items():
                if key.startswith('protocol_'):
                    print(f"  {key.replace('protocol_', '')}: {value}")

        return self.packets_data

    def _estimate_packet_count(self) -> int:
        """Estimate total packets in file (for progress calculation)."""
        try:
            # Simple estimation based on file size
            file_size = os.path.getsize(self.pcap_file)
            # Average packet size is about 500-1500 bytes in typical traffic
            estimated_packets = file_size // 1000
            return max(100, estimated_packets)  # Minimum 100 for small files
        except:
            return 1000  # Default estimate

    def save_to_json(self, output_file: str, pretty: bool = True):
        """Save parsed packet data to JSON file."""
        with open(output_file, 'w') as f:
            if pretty:
                json.dump(self.packets_data, f, indent=2, default=str)
            else:
                json.dump(self.packets_data, f, default=str)
        return output_file

    def save_to_csv(self, output_file: str):
        """Save parsed packet data to CSV file."""
        if not PANDAS_AVAILABLE:
            raise ImportError("pandas required for CSV export")

        # Convert to pandas DataFrame and save
        df = pd.DataFrame(self.packets_data)
        df.to_csv(output_file, index=False, encoding='utf-8')
        return output_file, df

    def get_dataframe(self) -> Optional[pd.DataFrame]:
        """Return parsed data as pandas DataFrame."""
        if not PANDAS_AVAILABLE:
            return None
        return pd.DataFrame(self.packets_data)

    def save_to_text(self, output_file: str, max_packets: int = 100):
        """Save human-readable summary to text file."""
        with open(output_file, 'w') as f:
            f.write(f"PCAP Analysis Report\n")
            f.write(f"File: {self.pcap_file}\n")
            f.write(f"Generated: {datetime.now().isoformat()}\n")
            f.write("=" * 80 + "\n\n")

            f.write(f"Total packets: {len(self.packets_data)}\n")
            f.write(f"Malformed packets: {self.stats.get('malformed_packets', 0)}\n\n")

            f.write("Sample Packets:\n")
            f.write("-" * 80 + "\n")

            for i, packet in enumerate(self.packets_data[:max_packets]):
                f.write(f"\nPacket {i + 1}:\n")
                f.write(f"  Timestamp: {packet.get('timestamp', 'N/A')}\n")
                f.write(f"  Source: {packet.get('source_ip', 'N/A')}:{packet.get('source_port', 'N/A')}\n")
                f.write(
                    f"  Destination: {packet.get('destination_ip', 'N/A')}:{packet.get('destination_port', 'N/A')}\n")
                f.write(f"  Protocol: {packet.get('protocol', 'N/A')}\n")
                f.write(f"  Length: {packet.get('packet_length', 'N/A')} bytes\n")

                if packet.get('payload_hex'):
                    f.write(f"  Payload (hex): {packet.get('payload_hex', 'N/A')[:100]}...\n")

                f.write("-" * 40 + "\n")

        return output_file

    def get_summary_stats(self) -> Dict[str, Any]:
        """Get summary statistics as a dictionary."""
        summary = {
            'file': self.pcap_file,
            'total_packets': len(self.packets_data),
            'malformed_packets': self.stats.get('malformed_packets', 0),
            'processing_errors': self.stats.get('processing_errors', 0),
            'protocols': {},
            'file_size': os.path.getsize(self.pcap_file) if os.path.exists(self.pcap_file) else 0,
            'parse_time': datetime.now().isoformat()
        }

        for key, value in self.stats.items():
            if key.startswith('protocol_'):
                summary['protocols'][key.replace('protocol_', '')] = value

        return summary


class ParseWorker(QThread):
    """Worker thread for parsing PCAP files in the background."""

    progress = pyqtSignal(int, int, dict)  # progress percentage, packet count, packet info
    finished = pyqtSignal(list, dict)  # packets data, statistics
    error = pyqtSignal(str)

    def __init__(self, pcap_file: str, max_packets: Optional[int] = None):
        super().__init__()
        self.pcap_file = pcap_file
        self.max_packets = max_packets
        self.parser = None

    def run(self):
        try:
            self.parser = PCAPParser(self.pcap_file, verbose=False)

            def progress_callback(percent, count, packet_info):
                self.progress.emit(percent, count, packet_info)

            packets_data = self.parser.parse(
                max_packets=self.max_packets,
                progress_callback=progress_callback
            )

            self.finished.emit(packets_data, dict(self.parser.stats))

        except Exception as e:
            self.error.emit(str(e))


class PCAPAnalyzerGUI(QMainWindow):
    """Graphical User Interface for the PCAP Analyzer."""

    def __init__(self):
        super().__init__()
        self.parser = None
        self.current_file = None
        self.packets_data = []
        self.init_ui()

    def init_ui(self):
        """Initialize the user interface."""
        self.setWindowTitle('PCAP File Analyzer')
        self.setGeometry(100, 100, 1400, 800)

        # Set application style
        self.setStyleSheet("""
            QMainWindow {
                background-color: #2b2b2b;
            }
            QGroupBox {
                font-weight: bold;
                border: 2px solid #555;
                border-radius: 5px;
                margin-top: 10px;
                padding-top: 10px;
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 10px;
                padding: 0 5px 0 5px;
            }
            QPushButton {
                background-color: #4a9eff;
                color: white;
                border: none;
                padding: 8px 15px;
                border-radius: 4px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #5aa8ff;
            }
            QPushButton:disabled {
                background-color: #666;
            }
            QTableWidget {
                background-color: #333;
                color: white;
                gridline-color: #555;
            }
            QHeaderView::section {
                background-color: #444;
                color: white;
                padding: 5px;
            }
            QTextEdit {
                background-color: #222;
                color: #eee;
                border: 1px solid #555;
            }
            QProgressBar {
                border: 1px solid #555;
                border-radius: 3px;
                text-align: center;
            }
            QProgressBar::chunk {
                background-color: #4a9eff;
                width: 10px;
            }
        """)

        # Create central widget and main layout
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        main_layout = QVBoxLayout(central_widget)

        # Create tab widget for different views
        self.tab_widget = QTabWidget()
        main_layout.addWidget(self.tab_widget)

        # Tab 1: Main Analysis
        self.create_main_tab()

        # Tab 2: Packet Details
        self.create_packet_details_tab()

        # Tab 3: Statistics
        self.create_statistics_tab()

        # Status bar
        self.status_bar = self.statusBar()
        self.status_bar.showMessage('Ready')

        # Initialize parser worker
        self.parse_worker = None

    def create_main_tab(self):
        """Create the main analysis tab."""
        main_tab = QWidget()
        layout = QVBoxLayout(main_tab)

        # File selection group
        file_group = QGroupBox("File Selection")
        file_layout = QVBoxLayout()

        # File path display and browse button
        file_path_layout = QHBoxLayout()
        self.file_path_label = QLabel("No file selected")
        self.file_path_label.setStyleSheet("color: #88ccff; font-weight: bold;")
        self.browse_button = QPushButton("Browse PCAP File")
        self.browse_button.clicked.connect(self.browse_file)
        file_path_layout.addWidget(self.file_path_label, 1)
        file_path_layout.addWidget(self.browse_button)
        file_layout.addLayout(file_path_layout)

        # File info
        self.file_info_label = QLabel("")
        self.file_info_label.setStyleSheet("color: #aaa;")
        file_layout.addWidget(self.file_info_label)

        file_group.setLayout(file_layout)
        layout.addWidget(file_group)

        # Parsing options group
        options_group = QGroupBox("Parsing Options")
        options_layout = QHBoxLayout()

        # Max packets
        options_layout.addWidget(QLabel("Max Packets:"))
        self.max_packets_spin = QSpinBox()
        self.max_packets_spin.setRange(0, 1000000)
        self.max_packets_spin.setValue(0)
        self.max_packets_spin.setSpecialValueText("All")
        options_layout.addWidget(self.max_packets_spin)

        # Verbose checkbox
        self.verbose_check = QCheckBox("Verbose Output")
        options_layout.addWidget(self.verbose_check)

        options_layout.addStretch()
        options_group.setLayout(options_layout)
        layout.addWidget(options_group)

        # Control buttons
        button_layout = QHBoxLayout()

        self.parse_button = QPushButton("Start Parsing")
        self.parse_button.clicked.connect(self.start_parsing)
        self.parse_button.setEnabled(False)

        self.stop_button = QPushButton("Stop")
        self.stop_button.clicked.connect(self.stop_parsing)
        self.stop_button.setEnabled(False)

        self.export_button = QPushButton("Export Results")
        self.export_button.clicked.connect(self.export_results)
        self.export_button.setEnabled(False)

        button_layout.addWidget(self.parse_button)
        button_layout.addWidget(self.stop_button)
        button_layout.addWidget(self.export_button)
        button_layout.addStretch()

        layout.addLayout(button_layout)

        # Progress bar
        self.progress_bar = QProgressBar()
        self.progress_label = QLabel("")
        layout.addWidget(self.progress_bar)
        layout.addWidget(self.progress_label)

        # Results table (packet list)
        table_group = QGroupBox("Packets")
        table_layout = QVBoxLayout()

        self.packets_table = QTableWidget()
        self.packets_table.setColumnCount(7)
        self.packets_table.setHorizontalHeaderLabels([
            "#", "Timestamp", "Source", "Destination", "Protocol",
            "Length", "Info"
        ])
        self.packets_table.horizontalHeader().setStretchLastSection(True)
        self.packets_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.packets_table.itemSelectionChanged.connect(self.on_packet_selected)

        table_layout.addWidget(self.packets_table)
        table_group.setLayout(table_layout)
        layout.addWidget(table_group)

        self.tab_widget.addTab(main_tab, "Analysis")

    def create_packet_details_tab(self):
        """Create the packet details tab."""
        details_tab = QWidget()
        layout = QVBoxLayout(details_tab)

        # Splitter for details view
        splitter = QSplitter(Qt.Vertical)

        # Top: Packet tree view
        self.packet_tree = QTreeWidget()
        self.packet_tree.setHeaderLabels(["Field", "Value"])
        self.packet_tree.setColumnWidth(0, 200)
        splitter.addWidget(self.packet_tree)

        # Bottom: Payload viewer
        payload_group = QGroupBox("Payload")
        payload_layout = QVBoxLayout()

        # Hex/ASCII toggle
        toggle_layout = QHBoxLayout()
        toggle_layout.addWidget(QLabel("View as:"))
        self.payload_view_combo = QComboBox()
        self.payload_view_combo.addItems(["Hex", "ASCII", "Raw"])
        self.payload_view_combo.currentTextChanged.connect(self.update_payload_view)
        toggle_layout.addWidget(self.payload_view_combo)
        toggle_layout.addStretch()
        payload_layout.addLayout(toggle_layout)

        # Payload text area
        self.payload_text = QTextEdit()
        self.payload_text.setFont(QFont("Courier", 10))
        payload_layout.addWidget(self.payload_text)

        payload_group.setLayout(payload_layout)
        splitter.addWidget(payload_group)

        splitter.setSizes([400, 300])
        layout.addWidget(splitter)

        self.tab_widget.addTab(details_tab, "Packet Details")

    def create_statistics_tab(self):
        """Create the statistics tab."""
        stats_tab = QWidget()
        layout = QVBoxLayout(stats_tab)

        # Statistics text area
        self.stats_text = QTextEdit()
        self.stats_text.setFont(QFont("Courier", 10))
        self.stats_text.setReadOnly(True)

        layout.addWidget(self.stats_text)

        self.tab_widget.addTab(stats_tab, "Statistics")

    def browse_file(self):
        """Open file dialog to select a PCAP file."""
        file_path, _ = QFileDialog.getOpenFileName(
            self, "Select PCAP File", "",
            "PCAP Files (*.pcap *.pcapng *.cap);;All Files (*.*)"
        )

        if file_path:
            self.current_file = file_path
            self.file_path_label.setText(os.path.basename(file_path))
            self.file_path_label.setToolTip(file_path)

            # Update file info
            try:
                file_size = os.path.getsize(file_path)
                size_str = self.format_file_size(file_size)
                self.file_info_label.setText(f"Size: {size_str} | Path: {file_path}")
            except:
                self.file_info_label.setText(f"Path: {file_path}")

            self.parse_button.setEnabled(True)
            self.status_bar.showMessage(f"Selected file: {file_path}")

    def format_file_size(self, size_bytes):
        """Format file size in human-readable format."""
        for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
            if size_bytes < 1024.0:
                return f"{size_bytes:.2f} {unit}"
            size_bytes /= 1024.0
        return f"{size_bytes:.2f} PB"

    def start_parsing(self):
        """Start parsing the selected PCAP file."""
        if not self.current_file:
            QMessageBox.warning(self, "Error", "Please select a PCAP file first.")
            return

        # Reset UI
        self.packets_table.setRowCount(0)
        self.packet_tree.clear()
        self.payload_text.clear()
        self.stats_text.clear()

        # Get parsing options
        max_packets = self.max_packets_spin.value()
        if max_packets == 0:
            max_packets = None

        # Disable controls
        self.parse_button.setEnabled(False)
        self.stop_button.setEnabled(True)
        self.export_button.setEnabled(False)
        self.browse_button.setEnabled(False)

        # Setup progress bar
        self.progress_bar.setValue(0)
        self.progress_label.setText("Starting...")

        # Create and start worker thread
        self.parse_worker = ParseWorker(self.current_file, max_packets)
        self.parse_worker.progress.connect(self.update_progress)
        self.parse_worker.finished.connect(self.parsing_finished)
        self.parse_worker.error.connect(self.parsing_error)
        self.parse_worker.start()

        self.status_bar.showMessage("Parsing in progress...")

    def stop_parsing(self):
        """Stop the parsing process."""
        if self.parse_worker and self.parse_worker.isRunning():
            self.parse_worker.terminate()
            self.parse_worker.wait()
            self.status_bar.showMessage("Parsing stopped by user")
            self.reset_ui_controls()

    def update_progress(self, percent, count, packet_info):
        """Update progress bar and add packet to table."""
        self.progress_bar.setValue(percent)
        self.progress_label.setText(f"Processed {count} packets...")

        # Add packet to table (update every 100 packets for performance)
        if count % 100 == 0 or count <= 100:
            row = self.packets_table.rowCount()
            self.packets_table.insertRow(row)

            # Add packet info to table
            items = [
                QTableWidgetItem(str(packet_info.get('packet_number', ''))),
                QTableWidgetItem(packet_info.get('timestamp', 'N/A')[:19] if packet_info.get('timestamp') else 'N/A'),
                QTableWidgetItem(f"{packet_info.get('source_ip', 'N/A')}:{packet_info.get('source_port', '')}"),
                QTableWidgetItem(
                    f"{packet_info.get('destination_ip', 'N/A')}:{packet_info.get('destination_port', '')}"),
                QTableWidgetItem(packet_info.get('protocol', 'N/A')),
                QTableWidgetItem(str(packet_info.get('packet_length', 'N/A'))),
                QTableWidgetItem(self.get_packet_summary(packet_info))
            ]

            # Color code by protocol
            protocol = packet_info.get('protocol', '')
            color = self.get_protocol_color(protocol)
            for item in items:
                item.setForeground(color)
                item.setFlags(item.flags() & ~Qt.ItemIsEditable)

            for col, item in enumerate(items):
                self.packets_table.setItem(row, col, item)

            # Auto-resize columns
            self.packets_table.resizeColumnsToContents()

    def get_protocol_color(self, protocol):
        """Get color for protocol type."""
        colors = {
            'TCP': QColor('#4a9eff'),  # Blue
            'UDP': QColor('#ffaa4a'),  # Orange
            'ICMP': QColor('#ff4a4a'),  # Red
            'IPv6': QColor('#4affaa'),  # Green
        }
        return colors.get(protocol, QColor('#cccccc'))

    def get_packet_summary(self, packet_info):
        """Create a summary string for the packet."""
        protocol = packet_info.get('protocol', '')
        if protocol == 'TCP':
            flags = packet_info.get('flags', '')
            return f"TCP [{flags}] Seq: {packet_info.get('sequence_number', '')}"
        elif protocol == 'UDP':
            return f"UDP Len: {packet_info.get('packet_length', '')}"
        elif protocol == 'ICMP':
            return "ICMP Packet"
        else:
            return f"{protocol} Packet"

    def parsing_finished(self, packets_data, stats):
        """Handle completion of parsing."""
        self.packets_data = packets_data
        self.stats = stats

        # Update statistics tab
        self.update_statistics()

        # Enable controls
        self.parse_button.setEnabled(True)
        self.stop_button.setEnabled(False)
        self.export_button.setEnabled(True)
        self.browse_button.setEnabled(True)

        # Final progress update
        self.progress_bar.setValue(100)
        self.progress_label.setText(f"Parsing complete! Processed {len(packets_data)} packets.")

        self.status_bar.showMessage(f"Parsing complete - {len(packets_data)} packets processed")

        # Show summary
        QMessageBox.information(
            self, "Parsing Complete",
            f"Successfully parsed {len(packets_data)} packets.\n\n"
            f"File: {os.path.basename(self.current_file)}\n"
            f"Malformed packets: {stats.get('malformed_packets', 0)}\n"
            f"Processing errors: {stats.get('processing_errors', 0)}"
        )

    def parsing_error(self, error_message):
        """Handle parsing errors."""
        QMessageBox.critical(self, "Parsing Error", f"Error during parsing:\n{error_message}")
        self.reset_ui_controls()
        self.status_bar.showMessage("Parsing failed")

    def reset_ui_controls(self):
        """Reset UI controls to initial state."""
        self.parse_button.setEnabled(True)
        self.stop_button.setEnabled(False)
        self.export_button.setEnabled(bool(self.packets_data))
        self.browse_button.setEnabled(True)
        self.progress_bar.setValue(0)
        self.progress_label.setText("")

    def on_packet_selected(self):
        """Handle packet selection in the table."""
        selected_rows = self.packets_table.selectedItems()
        if not selected_rows:
            return

        # Get packet number from first column of selected row
        row = selected_rows[0].row()
        packet_number_item = self.packets_table.item(row, 0)

        if packet_number_item:
            packet_num = int(packet_number_item.text())
            self.display_packet_details(packet_num - 1)  # Convert to 0-based index

    def display_packet_details(self, packet_index):
        """Display detailed information for a specific packet."""
        if 0 <= packet_index < len(self.packets_data):
            packet = self.packets_data[packet_index]

            # Clear and populate tree view
            self.packet_tree.clear()

            # Add packet information to tree
            categories = {
                "General": [
                    ("Packet Number", packet.get('packet_number')),
                    ("Timestamp", packet.get('timestamp')),
                    ("Length", f"{packet.get('packet_length')} bytes"),
                ],
                "Ethernet": [
                    ("Source MAC", packet.get('eth_src')),
                    ("Destination MAC", packet.get('eth_dst')),
                ],
                "Network Layer": [
                    ("Source IP", packet.get('source_ip')),
                    ("Destination IP", packet.get('destination_ip')),
                    ("Protocol", packet.get('protocol')),
                    ("TTL", packet.get('ttl')),
                ],
                "Transport Layer": [
                    ("Source Port", packet.get('source_port')),
                    ("Destination Port", packet.get('destination_port')),
                    ("Flags", packet.get('flags')),
                    ("Window Size", packet.get('window_size')),
                    ("Sequence Number", packet.get('sequence_number')),
                    ("Acknowledgment Number", packet.get('acknowledgment_number')),
                ]
            }

            for category, fields in categories.items():
                category_item = QTreeWidgetItem(self.packet_tree, [category])
                for field_name, field_value in fields:
                    if field_value is not None:
                        field_item = QTreeWidgetItem(category_item, [field_name, str(field_value)])

                category_item.setExpanded(True)

            # Update payload view
            self.update_payload_view()

            # Switch to details tab
            self.tab_widget.setCurrentIndex(1)

    def update_payload_view(self):
        """Update payload display based on selected view mode."""
        selected_rows = self.packets_table.selectedItems()
        if not selected_rows:
            return

        row = selected_rows[0].row()
        packet_index = int(self.packets_table.item(row, 0).text()) - 1

        if 0 <= packet_index < len(self.packets_data):
            packet = self.packets_data[packet_index]
            view_mode = self.payload_view_combo.currentText()

            if packet.get('payload'):
                payload = packet['payload']

                if view_mode == "Hex":
                    # Display as hex dump
                    hex_str = payload.hex()
                    formatted_hex = ' '.join(hex_str[i:i + 2] for i in range(0, len(hex_str), 2))
                    # Add ASCII representation on the side
                    ascii_repr = ''.join(chr(b) if 32 <= b < 127 else '.' for b in payload[:256])
                    self.payload_text.setText(f"Hex: {formatted_hex[:512]}...\n\nASCII: {ascii_repr}")

                elif view_mode == "ASCII":
                    # Try to decode as text
                    try:
                        decoded = payload.decode('utf-8', errors='ignore')
                        self.payload_text.setText(decoded[:1000])
                    except:
                        self.payload_text.setText("Cannot decode as text")
                else:  # Raw
                    self.payload_text.setText(str(payload[:500]))
            else:
                self.payload_text.setText("No payload available")

    def update_statistics(self):
        """Update statistics tab with parsing results."""
        if not self.packets_data:
            return

        stats_text = "PCAP ANALYSIS STATISTICS\n"
        stats_text += "=" * 50 + "\n\n"

        # Basic file info
        stats_text += f"File: {self.current_file}\n"
        stats_text += f"Total Packets: {len(self.packets_data)}\n"
        stats_text += f"Malformed Packets: {self.stats.get('malformed_packets', 0)}\n"
        stats_text += f"Processing Errors: {self.stats.get('processing_errors', 0)}\n\n"

        # Protocol statistics
        stats_text += "PROTOCOL DISTRIBUTION\n"
        stats_text += "-" * 30 + "\n"

        protocol_counts = {}
        for key, value in self.stats.items():
            if key.startswith('protocol_'):
                protocol_name = key.replace('protocol_', '')
                protocol_counts[protocol_name] = value

        total = sum(protocol_counts.values())
        for protocol, count in sorted(protocol_counts.items(), key=lambda x: x[1], reverse=True):
            percentage = (count / total * 100) if total > 0 else 0
            stats_text += f"{protocol:10} {count:6} packets ({percentage:5.1f}%)\n"

        # Top talkers
        stats_text += "\nTOP SOURCE IP ADDRESSES\n"
        stats_text += "-" * 30 + "\n"

        src_ips = {}
        for packet in self.packets_data:
            src_ip = packet.get('source_ip')
            if src_ip:
                src_ips[src_ip] = src_ips.get(src_ip, 0) + 1

        for ip, count in sorted(src_ips.items(), key=lambda x: x[1], reverse=True)[:10]:
            stats_text += f"{ip:20} {count:6} packets\n"

        # Port statistics
        stats_text += "\nPORT USAGE\n"
        stats_text += "-" * 30 + "\n"

        ports = {}
        for packet in self.packets_data:
            src_port = packet.get('source_port')
            dst_port = packet.get('destination_port')

            if src_port:
                ports[f"Source {src_port}"] = ports.get(f"Source {src_port}", 0) + 1
            if dst_port:
                ports[f"Dest {dst_port}"] = ports.get(f"Dest {dst_port}", 0) + 1

        for port, count in sorted(ports.items(), key=lambda x: x[1], reverse=True)[:10]:
            stats_text += f"{port:20} {count:6} packets\n"

        self.stats_text.setText(stats_text)

    def export_results(self):
        """Export parsing results to file."""
        if not self.packets_data:
            QMessageBox.warning(self, "Error", "No data to export. Please parse a file first.")
            return

        # Get export format
        format_dialog = QMessageBox(self)
        format_dialog.setWindowTitle("Export Format")
        format_dialog.setText("Select export format:")

        json_button = format_dialog.addButton("JSON", QMessageBox.ActionRole)
        csv_button = format_dialog.addButton("CSV", QMessageBox.ActionRole)
        txt_button = format_dialog.addButton("Text Report", QMessageBox.ActionRole)
        all_button = format_dialog.addButton("All Formats", QMessageBox.ActionRole)
        cancel_button = format_dialog.addButton("Cancel", QMessageBox.RejectRole)

        format_dialog.exec_()

        clicked_button = format_dialog.clickedButton()

        if clicked_button == cancel_button:
            return

        # Get output directory
        output_dir = QFileDialog.getExistingDirectory(
            self, "Select Output Directory", "",
            QFileDialog.ShowDirsOnly
        )

        if not output_dir:
            return

        base_name = os.path.splitext(os.path.basename(self.current_file))[0]
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

        try:
            # Create parser instance for export
            parser = PCAPParser(self.current_file)
            parser.packets_data = self.packets_data
            parser.stats = defaultdict(int, self.stats)

            exported_files = []

            if clicked_button == json_button or clicked_button == all_button:
                json_file = os.path.join(output_dir, f"{base_name}_{timestamp}.json")
                parser.save_to_json(json_file)
                exported_files.append(json_file)

            if clicked_button == csv_button or clicked_button == all_button:
                if PANDAS_AVAILABLE:
                    csv_file = os.path.join(output_dir, f"{base_name}_{timestamp}.csv")
                    parser.save_to_csv(csv_file)
                    exported_files.append(csv_file)
                else:
                    QMessageBox.warning(self, "Warning", "CSV export requires pandas library")

            if clicked_button == txt_button or clicked_button == all_button:
                txt_file = os.path.join(output_dir, f"{base_name}_{timestamp}_report.txt")
                parser.save_to_text(txt_file)
                exported_files.append(txt_file)

            # Show success message
            if exported_files:
                files_list = "\n".join([f"• {os.path.basename(f)}" for f in exported_files])
                QMessageBox.information(
                    self, "Export Successful",
                    f"Exported {len(exported_files)} file(s):\n\n{files_list}\n\n"
                    f"Saved to: {output_dir}"
                )
                self.status_bar.showMessage(f"Exported {len(exported_files)} file(s)")

        except Exception as e:
            QMessageBox.critical(self, "Export Error", f"Failed to export data:\n{str(e)}")


def run_cli():
    """Run the command-line interface."""
    import argparse

    parser = argparse.ArgumentParser(
        description='Parse PCAP/PCAPNG files and extract detailed packet information',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s capture.pcap -o output.json
  %(prog)s capture.pcap --max-packets 1000 --format csv --verbose
  %(prog)s capture.pcap --gui
  %(prog)s capture.pcap --all-formats --output-dir ./results
        """
    )

    parser.add_argument('pcap_file', nargs='?', help='Path to PCAP/PCAPNG file')
    parser.add_argument('-o', '--output', default='pcap_analysis.json',
                        help='Output file name (default: pcap_analysis.json)')
    parser.add_argument('-f', '--format', choices=['json', 'csv', 'txt', 'all'],
                        default='json', help='Output format (default: json)')
    parser.add_argument('-m', '--max-packets', type=int,
                        help='Maximum number of packets to parse')
    parser.add_argument('-v', '--verbose', action='store_true',
                        help='Enable verbose output')
    parser.add_argument('--gui', action='store_true',
                        help='Launch graphical user interface')
    parser.add_argument('--output-dir', default='.',
                        help='Output directory (default: current directory)')
    parser.add_argument('--list-formats', action='store_true',
                        help='List available output formats and exit')

    args = parser.parse_args()

    if args.list_formats:
        print("Available output formats:")
        print("  json  - JSON format with all packet details")
        print("  csv   - CSV format for spreadsheet analysis")
        print("  txt   - Text report with statistics")
        print("  all   - Export in all available formats")
        return

    if args.gui:
        if not GUI_AVAILABLE:
            print("Error: PyQt5 is required for GUI mode. Install with: pip install PyQt5")
            sys.exit(1)

        app = QApplication(sys.argv)
        app.setStyle('Fusion')  # Modern style

        # Create and show main window
        window = PCAPAnalyzerGUI()
        window.show()

        # If a file was provided as argument, load it
        if args.pcap_file and os.path.exists(args.pcap_file):
            window.current_file = args.pcap_file
            window.file_path_label.setText(os.path.basename(args.pcap_file))
            window.parse_button.setEnabled(True)

        sys.exit(app.exec_())
    else:
        # CLI mode
        if not args.pcap_file:
            parser.print_help()
            print("\nError: PCAP file is required for CLI mode")
            sys.exit(1)

        try:
            # Initialize parser
            parser = PCAPParser(args.pcap_file, verbose=args.verbose)

            # Parse the PCAP file
            packets = parser.parse(max_packets=args.max_packets)

            if not packets:
                print("No packets were parsed successfully.")
                return

            # Save output based on specified format
            import os
            output_path = os.path.join(args.output_dir, args.output)
            base_name = os.path.splitext(output_path)[0]

            if args.format == 'json' or args.format == 'all':
                output_file = parser.save_to_json(f"{base_name}.json")
                print(f"✓ JSON data saved to: {output_file}")

            if args.format == 'csv' or args.format == 'all':
                if PANDAS_AVAILABLE:
                    output_file, df = parser.save_to_csv(f"{base_name}.csv")
                    print(f"✓ CSV data saved to: {output_file}")
                else:
                    print("✗ Skipping CSV output: pandas not installed")

            if args.format == 'txt' or args.format == 'all':
                output_file = parser.save_to_text(f"{base_name}.txt")
                print(f"✓ Text report saved to: {output_file}")

            # Display DataFrame if pandas is available
            if PANDAS_AVAILABLE and (args.format == 'csv' or args.verbose):
                df = parser.get_dataframe()
                if df is not None:
                    print("\n=== DATA SUMMARY ===")
                    print(f"Total packets: {len(df)}")
                    print(f"Columns: {', '.join(df.columns)}")

                    # Show protocol distribution
                    if 'protocol' in df.columns:
                        print("\nProtocol distribution:")
                        print(df['protocol'].value_counts().to_string())

                    # Show top source IPs
                    if 'source_ip' in df.columns:
                        print("\nTop 5 source IPs:")
                        print(df['source_ip'].value_counts().head().to_string())

            # Print summary statistics
            summary = parser.get_summary_stats()
            print("\n=== PARSING SUMMARY ===")
            print(f"File: {summary['file']}")
            print(f"File size: {parser.format_file_size(summary['file_size'])}")
            print(f"Total packets: {summary['total_packets']}")
            print(f"Malformed packets: {summary['malformed_packets']}")
            print(f"Processing errors: {summary['processing_errors']}")

            if summary['protocols']:
                print("\nProtocols found:")
                for proto, count in sorted(summary['protocols'].items(), key=lambda x: x[1], reverse=True):
                    print(f"  {proto}: {count}")

        except Exception as e:
            print(f"Error: {str(e)}", file=sys.stderr)
            sys.exit(1)


def main():
    """Main entry point."""
    # Check if running without arguments
    if len(sys.argv) == 1:
        print("PCAP File Analyzer - Network Packet Inspector")
        print("=" * 50)
        print("\nUsage options:")
        print("  1. Run with --gui for graphical interface")
        print("  2. Run with a PCAP file for command-line analysis")
        print("  3. Run with --help for all options\n")

        # Ask user what they want to do
        try:
            choice = input("Enter choice (1 for GUI, 2 for CLI, or 'q' to quit): ").strip()

            if choice == '1':
                sys.argv.append('--gui')
            elif choice == '2':
                pcap_file = input("Enter path to PCAP file: ").strip()
                if pcap_file:
                    sys.argv.append(pcap_file)
                else:
                    print("No file provided. Exiting.")
                    return
            elif choice.lower() == 'q':
                return
            else:
                print("Invalid choice. Exiting.")
                return
        except KeyboardInterrupt:
            print("\nExiting.")
            return

    run_cli()


if __name__ == "__main__":
    main()