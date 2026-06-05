# AI-Powered Network Intrusion Detection System (AI-IDS)

A machine learning–based Intrusion Detection System (IDS) that trains a Random Forest classifier on the NSL-KDD dataset and performs live network traffic analysis to detect DoS attacks, port scans, and other intrusions in real time.

---

## Table of Contents

- [Overview](#overview)
- [Project Structure](#project-structure)
- [How It Works](#how-it-works)
- [Dataset](#dataset)
- [Attack Categories](#attack-categories)
- [Setup & Installation](#setup--installation)
- [Usage](#usage)
- [File Descriptions](#file-descriptions)
- [Model Details](#model-details)
- [Notes & Limitations](#notes--limitations)

---

## Overview

This project implements a full pipeline for network intrusion detection:

1. **Preprocessing** — Load and clean NSL-KDD data, encode categorical features, and normalize numerical features.
2. **Training** — Train a Random Forest classifier to classify network connections into 5 categories: `normal`, `dos`, `probe`, `r2l`, and `u2r`.
3. **Live Detection** — Sniff live network packets, extract flow-level features, and classify traffic in real time using the trained model.
4. **Attack Simulation** — Simulate SYN flood, port scan, and normal traffic for testing the detector.

---

## Project Structure

```
.
├── data/
│   ├── KDDTrain+.txt          # NSL-KDD training dataset
│   └── KDDTest+.txt           # NSL-KDD test dataset
├── models/                    # Saved model artifacts (auto-generated)
│   ├── ids_rf_model.pkl       # Trained Random Forest model
│   ├── scaler.pkl             # StandardScaler
│   ├── label_encoder.pkl      # Label encoder for attack categories
│   ├── cat_encoders.pkl       # Encoders for categorical features
│   └── feature_names.pkl      # Ordered feature names list
├── attack_syn_flood.py        # Attack simulation script
├── compare_dos.py             # Tool to inspect real DoS samples
├── feature_extractor.py       # Flow-level feature extraction from packets
├── live_detection.py          # Live packet sniffing and real-time classification
├── loop.py                    # Utility to list available network interfaces
├── main.py                    # Utility to list interfaces with detailed info
├── preprocess.py              # Data loading and preprocessing pipeline
├── train_model.py             # Model training and evaluation
└── requirements.txt           # Python dependencies
```

---

## How It Works

```
Raw Network Traffic
        │
        ▼
  Packet Sniffing (scapy)
        │
        ▼
  Flow Aggregation (2-second windows)
        │
        ▼
  Feature Extraction (NSL-KDD format)
        │
        ▼
  Scaling (StandardScaler)
        │
        ▼
  Random Forest Classifier
        │
        ▼
  Label: normal / dos / probe / r2l / u2r
```

The detector aggregates packets into 2-second windows per destination host, computes NSL-KDD–compatible flow features (byte counts, connection rates, error rates, service distribution), scales them, and runs them through the trained classifier.

---

## Dataset

This project uses the **NSL-KDD** dataset, an improved version of the original KDD Cup 1999 dataset. It must be downloaded separately and placed in the `data/` directory.

- Training file: `data/KDDTrain+.txt`
- Test file: `data/KDDTest+.txt`

**Download:** [NSL-KDD Dataset on Kaggle](https://www.kaggle.com/datasets/hassan06/nslkdd) or [UNB official page](https://www.unb.ca/cic/datasets/nsl.html)

---

## Attack Categories

The model classifies traffic into 5 categories:

| Label    | Description                                      | Example Attacks                                   |
|----------|--------------------------------------------------|---------------------------------------------------|
| `normal` | Legitimate network traffic                       | —                                                 |
| `dos`    | Denial of Service — overwhelm a target           | SYN flood, Neptune, Smurf, Teardrop               |
| `probe`  | Reconnaissance / port scanning                   | Nmap, IPSweep, Portsweep, Satan                   |
| `r2l`    | Remote-to-Local — unauthorized remote access     | FTP write, Guess password, IMAP exploit           |
| `u2r`    | User-to-Root — local privilege escalation        | Buffer overflow, Rootkit, SQL attack              |

---

## Setup & Installation

### 1. Clone or download the project

```bash
git clone <your-repo-url>
cd ai-ids
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

> **Windows note:** Scapy on Windows requires [Npcap](https://npcap.com/) to be installed for packet sniffing.  
> **Linux/macOS:** Run sniffing scripts with `sudo`.

### 3. Place the NSL-KDD dataset

```
data/
├── KDDTrain+.txt
└── KDDTest+.txt
```

---

## Usage

### Step 1 — Preprocess the data

```bash
python preprocess.py
```

Encodes features, fits scalers and encoders, and saves all artifacts to `models/`.

### Step 2 — Train the model

```bash
python train_model.py
```

Trains a Random Forest classifier, prints validation accuracy and a classification report, and saves the model to `models/ids_rf_model.pkl`.

### Step 3 — Find your loopback interface name

```bash
python loop.py
# or for more detail:
python main.py
```

Copy the exact interface name for your loopback adapter (e.g., `Software Loopback Interface 1` on Windows, `lo` on Linux/macOS).

### Step 4 — Start live detection

```bash
# Windows (run as Administrator)
python live_detection.py

# Linux/macOS
sudo python live_detection.py
```

Update the `iface` parameter in `live_detection.py` to match your interface name.

### Step 5 — Simulate attacks (optional, separate terminal)

```bash
# Windows (run as Administrator)
python attack_syn_flood.py

# Linux/macOS
sudo python attack_syn_flood.py
```

Available simulations:
- `1` — SYN flood (DoS)
- `2` — Port scan (Probe)
- `3` — Normal HTTP traffic
- `4` — Run all sequentially

### (Optional) Inspect a real DoS sample

```bash
python compare_dos.py
```

Prints the raw feature values of a real DoS sample from the dataset for comparison with live detections.

---

## File Descriptions

| File                  | Purpose                                                                                  |
|-----------------------|------------------------------------------------------------------------------------------|
| `preprocess.py`       | Loads NSL-KDD data, encodes categoricals, scales features, saves all model artifacts     |
| `train_model.py`      | Trains the Random Forest classifier and evaluates it on a held-out validation split      |
| `feature_extractor.py`| Extracts NSL-KDD–compatible features from a list of raw Scapy packets (single flow)     |
| `live_detection.py`   | Sniffs live traffic, aggregates flows in 2-second windows, classifies per destination host|
| `attack_syn_flood.py` | Simulates SYN flood, port scan, and normal HTTP traffic on localhost                     |
| `compare_dos.py`      | Loads a real DoS sample from the dataset and prints its feature values                   |
| `loop.py`             | Lists available network interface names via Scapy                                        |
| `main.py`             | Lists interfaces with detailed Scapy `conf.ifaces` output                                |

---

## Model Details

| Parameter         | Value                          |
|-------------------|--------------------------------|
| Algorithm         | Random Forest                  |
| Estimators        | 100 trees                      |
| Train/Val Split   | 80% / 20% (stratified)         |
| Feature scaling   | StandardScaler                 |
| Categorical encoding | LabelEncoder (per column)   |
| Output classes    | `normal`, `dos`, `probe`, `r2l`, `u2r` |

**Key features used:**

- Flow statistics: `count`, `srv_count`, `same_srv_rate`, `diff_srv_rate`
- Byte counts: `src_bytes`, `dst_bytes`
- Categorical: `protocol_type`, `service`, `flag`
- Error rates: `serror_rate`, `srv_serror_rate`, `rerror_rate`, `srv_rerror_rate`
- Destination host stats: `dst_host_count`, `dst_host_srv_count`, `dst_host_same_src_port_rate`, etc.

---

## Notes & Limitations

- **Loopback only by default** — `live_detection.py` is configured to sniff on the loopback interface. Change the `iface` value to monitor a real network adapter.
- **Root/Admin required** — Raw packet sniffing and sending requires elevated privileges on all platforms.
- **NSL-KDD feature approximation** — Live feature extraction approximates NSL-KDD statistics from short packet windows. Some features (e.g., `duration`, `logged_in`) are set to zero as they require session-layer information not available from raw packets alone.
- **Not production-ready** — This is a research/educational project. A production IDS would require more robust flow tracking, persistent state, and much larger traffic windows.
- **`r2l` and `u2r` detection** — These attack categories require application-layer or session-layer context that is difficult to capture from raw packets in short windows. Detection accuracy for these classes in live mode will be lower than on the dataset.
