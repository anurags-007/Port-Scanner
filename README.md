# ⚡ Modern Python Port Scanner

A high-performance, aesthetically pleasing port scanner built with Python and [Rich](https://github.com/Textualize/rich). Designed for efficiency, clarity, and ease of use.

![License](https://img.shields.io/badge/license-MIT-green)
![Python](https://img.shields.io/badge/python-3.7%2B-blue)
![Aesthetics](https://img.shields.io/badge/aesthetics-premium-magenta)

## ✨ Features

- 🚀 **High Performance:** Concurrent scanning using `ThreadPoolExecutor`.
- 🎨 **Beautiful UI:** Professional terminal output with progress bars and styled tables.
- 🔍 **Service Discovery:** Automatic mapping of ports to services and banner grabbing for version detection.
- 🎯 **Flexible Targeting:** Support for specific port ranges or "Top Common" presets.
- 🛡️ **Clean Code:** Modular and easy to extend.

## 🚀 Quick Start

### Prerequisites

- Python 3.7+
- `pip`

### Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/anurags-007/Port-Scanner.git
   cd Port-Scanner
   ```

2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

### Usage

**Scan a target for the top 10 common ports:**
```bash
python scanner.py scanme.nmap.org --top 10
```

**Scan a custom port range:**
```bash
python scanner.py 192.168.1.1 -p 1-1024
```

**Increase scanning speed (threads):**
```bash
python scanner.py target.com -t 200
```

## 📸 Example Output

Here is what it looks like when scanning Google's DNS (`8.8.8.8`):

```text
Enter target host (IP/Domain): 8.8.8.8
╭─── Scan Configuration ────╮
│ Target: 8.8.8.8 (8.8.8.8) │
│ Range: 1 - 1024           │
│ Threads: 100              │
│ Timeout: 1.0s             │
╰───────────────────────────╯
                                            
          Scan Results for 8.8.8.8          
┏━━━━━━┳━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━┓
┃ Port ┃ Status ┃ Service ┃ Banner/Version ┃
┡━━━━━━╇━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━┩
│   53 │ OPEN   │ domain  │ -              │
├──────┼────────┼─────────┼────────────────┤
│  443 │ OPEN   │ https   │ -              │
├──────┼────────┼─────────┼────────────────┤
│  853 │ OPEN   │ unknown │ -              │
└──────┴────────┴─────────┴────────────────┘
```

## 📋 Available Options

| Option | Description | Default |
|--------|-------------|---------|
| `target` | Target host (IP or domain) | (Required) |
| `-p`, `--ports` | Port range (e.g. `1-1000` or `80,443`) | `1-1024` |
| `--top` | Scan top X common ports (`10` or `20`) | - |
| `-t`, `--threads` | Number of concurrent threads | `100` |
| `-w`, `--timeout` | Socket timeout in seconds | `1.0` |

## 🛡️ Ethical Disclaimer

> [!CAUTION]
> This tool is for educational and authorized security testing purposes only. **Unauthorized scanning of networks is illegal and unethical.** The author is not responsible for any misuse of this tool. Only scan targets you own or have explicit permission to test.

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
