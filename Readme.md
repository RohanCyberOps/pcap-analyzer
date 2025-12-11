# PCAP File Analyzer

[![Python](https://img.shields.io/badge/Python-3.7%2B-blue)](https://www.python.org/)
[![Scapy](https://img.shields.io/badge/Scapy-2.5%2B-orange)](https://scapy.net/)
[![License](https://img.shields.io/badge/License-MIT-green)](LICENSE)

A comprehensive PCAP/PCAPNG file analyzer with both command-line and graphical interfaces. Extract detailed packet-level information, analyze network traffic, and export results in multiple formats.

## Features

### 📊 **Core Capabilities**
- **Multi-format Support**: Parse PCAP and PCAPNG files
- **Comprehensive Packet Analysis**: Extract 15+ packet fields including IP addresses, ports, protocols, timestamps, payloads, and more
- **Memory-Efficient Processing**: Stream processing for multi-GB files without loading entire file into memory
- **Robust Error Handling**: Gracefully handles malformed packets and continues processing

### 🎨 **Graphical User Interface**
- **Modern Dark Theme**: Easy on the eyes during extended analysis sessions
- **Multi-Tab Interface**: Separate views for analysis, packet details, and statistics
- **Real-time Progress**: Live progress bar and packet counter
- **Interactive Packet Inspection**: Click any packet to see detailed hierarchical view
- **Color-coded Protocols**: Visual differentiation (TCP=blue, UDP=orange, ICMP=red)
- **Multiple Payload Views**: Hex, ASCII, and raw payload display

### 📈 **Analysis & Statistics**
- **Protocol Distribution**: Breakdown by TCP, UDP, ICMP, and others
- **Top Talkers**: Identify most active source IP addresses
- **Port Usage Analysis**: Most common source and destination ports
- **File Statistics**: File size, packet counts, error rates
- **Packet Summary**: Quick overview of each packet's key characteristics

### 📤 **Export Options**
- **JSON Export**: Complete structured data with all fields
- **CSV Export**: Tabular format for spreadsheet/pandas analysis
- **Text Report**: Human-readable summary with statistics
- **Batch Export**: Export to all formats simultaneously

## Installation

### Basic Installation (CLI only)
```bash
pip install scapy tqdm
```

### Full Installation (with GUI)
```bash
pip install scapy pandas tqdm PyQt5
```

### Development Installation
```bash
git clone https://github.com/RohanCyberOps/pcap-analyzer.git
cd pcap-analyzer
pip install -r requirements.txt
```

## Quick Start

### Launch GUI
```bash
python pcap_analyzer.py --gui
```

### Analyze a PCAP file
```bash
python pcap_analyzer.py capture.pcap
```

### Interactive Mode
```bash
python pcap_analyzer.py
```

## Usage Examples

### Command Line Interface
```bash
# Basic analysis to JSON
python pcap_analyzer.py capture.pcap

# Limit to first 1000 packets with verbose output
python pcap_analyzer.py capture.pcap --max-packets 1000 --verbose

# Export to CSV format
python pcap_analyzer.py capture.pcap --format csv --output packets.csv

# Export to all formats
python pcap_analyzer.py capture.pcap --format all --output-dir ./analysis

# Get help
python pcap_analyzer.py --help
```

### GUI Features
1. **Browse**: Click "Browse PCAP File" to select your capture file
2. **Configure**: Set packet limits and options
3. **Parse**: Click "Start Parsing" to analyze the file
4. **Explore**: Click packets in the table to see detailed views
5. **Export**: Click "Export Results" to save in your preferred format

## Supported Packet Fields

| Field | Description | Example |
|-------|-------------|---------|
| `timestamp` | Packet capture time | 2023-10-15T14:30:22.123456 |
| `source_ip` | Source IP address | 192.168.1.100 |
| `destination_ip` | Destination IP address | 8.8.8.8 |
| `source_port` | Source port (TCP/UDP) | 54321 |
| `destination_port` | Destination port (TCP/UDP) | 80 |
| `protocol` | Protocol type | TCP, UDP, ICMP, IPv6 |
| `packet_length` | Total packet size in bytes | 1500 |
| `payload_hex` | Payload in hexadecimal | 0102030405... |
| `eth_src` | Source MAC address | 00:11:22:33:44:55 |
| `eth_dst` | Destination MAC address | 66:77:88:99:aa:bb |
| `ttl` | Time To Live | 64 |
| `flags` | TCP flags | SA, A, PSH, etc. |
| `window_size` | TCP window size | 64240 |
| `sequence_number` | TCP sequence number | 1234567890 |
| `acknowledgment_number` | TCP ACK number | 1234567891 |

## Output Formats

### JSON Output
```json
[
  {
    "timestamp": "2023-10-15T14:30:22.123456",
    "source_ip": "192.168.1.100",
    "destination_ip": "8.8.8.8",
    "source_port": 54321,
    "destination_port": 53,
    "protocol": "UDP",
    "packet_length": 78,
    "payload_hex": "0102030405060708...",
    "eth_src": "00:11:22:33:44:55",
    "eth_dst": "66:77:88:99:aa:bb",
    "ttl": 64
  }
]
```

### CSV Output
```csv
packet_number,timestamp,source_ip,destination_ip,protocol,packet_length,payload_hex
1,2023-10-15T14:30:22,192.168.1.100,8.8.8.8,TCP,1500,0102030405...
2,2023-10-15T14:30:23,192.168.1.101,8.8.4.4,UDP,548,0607080910...
```

### Text Report
```
PCAP ANALYSIS STATISTICS
==================================================
File: capture.pcap
Total Packets: 10,245
Malformed Packets: 12
Processing Errors: 3

PROTOCOL DISTRIBUTION
------------------------------
TCP          6,234 packets (60.8%)
UDP          3,567 packets (34.8%)
ICMP           444 packets ( 4.3%)

TOP SOURCE IP ADDRESSES
------------------------------
192.168.1.100        1,234 packets
192.168.1.101          987 packets
10.0.0.1               654 packets
```

## Performance Considerations

### Memory Efficiency
- **Stream Processing**: Uses Scapy's `PcapReader` to process one packet at a time
- **No Full Loading**: Never loads entire PCAP file into memory
- **Optimized Display**: GUI shows packets in batches (100 at a time) for responsiveness

### Processing Speed
- **Background Threading**: GUI remains responsive during parsing
- **Progress Feedback**: Real-time updates on parsing progress
- **Configurable Limits**: Limit packet count for quick analysis

### Large File Support
```bash
# Analyze large files with packet limits
python pcap_analyzer.py large_capture.pcap --max-packets 50000

# Export to compressed formats
python pcap_analyzer.py large_capture.pcap --format csv --output compressed.csv
```

## Advanced Usage

### Custom Analysis Script
```python
from pcap_analyzer import PCAPParser

# Create parser instance
parser = PCAPParser("capture.pcap", verbose=True)

# Parse with custom callback
def progress_callback(percent, count, packet_info):
    print(f"Progress: {percent}% - Packet {count}")

packets = parser.parse(max_packets=1000, progress_callback=progress_callback)

# Access parsed data
for packet in packets[:10]:
    print(f"{packet['source_ip']}:{packet['source_port']} -> "
          f"{packet['destination_ip']}:{packet['destination_port']}")

# Get summary statistics
stats = parser.get_summary_stats()
print(f"Total packets: {stats['total_packets']}")
print(f"Protocols: {stats['protocols']}")
```

### Batch Processing
```bash
#!/bin/bash
# Batch process multiple PCAP files
for file in ./captures/*.pcap; do
    echo "Processing $file..."
    python pcap_analyzer.py "$file" --format csv --output-dir ./results
done
```

## GUI Keyboard Shortcuts

| Shortcut | Action |
|----------|--------|
| `Ctrl+O` | Open PCAP file |
| `Ctrl+P` | Start parsing |
| `Ctrl+S` | Stop parsing |
| `Ctrl+E` | Export results |
| `Ctrl+Q` | Quit application |
| `Tab` | Switch between tabs |
| `F1` | Show help (planned) |

## Troubleshooting

### Common Issues

1. **"Scapy library not found"**
   ```bash
   pip install scapy
   ```

2. **"pandas not installed"** (CSV export)
   ```bash
   pip install pandas
   ```

3. **"PyQt5 not installed"** (GUI mode)
   ```bash
   pip install PyQt5
   ```

4. **Memory errors with very large files**
   - Use `--max-packets` to limit processing
   - Ensure sufficient disk space for output files
   - Process in chunks if needed

5. **Malformed packet warnings**
   - These are normal for some capture files
   - Warnings don't stop processing
   - Count of malformed packets shown in summary

### Debug Mode
```bash
# Enable verbose output
python pcap_analyzer.py capture.pcap --verbose

# Test with sample packet
python -c "from scapy.all import *; print('Scapy version:', __version__)"
```

## Project Structure

```
pcap_analyzer/
├── pcap_analyzer.py      # Main application file
├── README.md             # This file
├── requirements.txt      # Python dependencies
├── examples/            # Example PCAP files
│   ├── sample.pcap
│   └── test_capture.pcap
├── docs/                # Documentation
│   ├── api.md
│   └── user_guide.md
└── tests/              # Test files
    ├── test_parser.py
    └── test_gui.py
```

## Dependencies

### Required
- **Python 3.7+**
- **Scapy 2.5+**: Packet manipulation and parsing

### Optional
- **pandas**: CSV export and DataFrame operations
- **tqdm**: Progress bars in CLI mode
- **PyQt5**: Graphical user interface

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/improvement`)
3. Commit changes (`git commit -am 'Add new feature'`)
4. Push to branch (`git push origin feature/improvement`)
5. Create Pull Request

### Development Setup
```bash
git clone https://github.com/RohanCyberOps/pcap-analyzer.git
cd pcap-analyzer
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
pip install -e ".[dev]"
```

### Running Tests
```bash
python -m pytest tests/
```

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Acknowledgments

- **Scapy Team**: For the excellent packet manipulation library
- **Python Community**: For the rich ecosystem of tools and libraries
- **Wireshark**: Inspiration for network analysis features

## Support

- **Documentation**: [GitHub Wiki](https://github.com/RohanCyberOps/pcap-analyzer/wiki)
- **Issues**: [GitHub Issues](https://github.com/RohanCyberOps/pcap-analyzer/issues)
- **Discussions**: [GitHub Discussions](https://github.com/RohanCyberOps/pcap-analyzer/discussions)

## Roadmap

- [ ] **Packet filtering** (BPF support)
- [ ] **Flow analysis** (conversation tracking)
- [ ] **GeoIP integration** (IP to location mapping)
- [ ] **DNS resolution** (reverse DNS lookups)
- [ ] **Threat intelligence** (IoC matching)
- [ ] **Packet crafting** (edit and resend packets)
- [ ] **Real-time capture** (live interface monitoring)

---

**Happy Packet Analyzing!** 🔍📦
