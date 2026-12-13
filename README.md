
# DocMeta Pro – Forensic Document Examination Workstation

## Project Overview
DocMeta Pro is a Python-based desktop application developed for forensic document examination. The application helps forensic examiners analyze digital documents by extracting metadata, calculating cryptographic hashes, identifying potential anomalies, and generating forensic reports.

The tool focuses on PDF and DOCX document analysis and provides a graphical user interface for evidence examination.

## Features
- Document metadata extraction
- PDF and DOCX file examination
- MD5, SHA-1, and SHA-256 hash calculation
- File integrity verification
- Detection of potential document anomalies
- Risk scoring system (High, Medium, Low)
- Timeline analysis
- Evidence statistics and graphical visualization
- Forensic report generation in HTML, JSON, and CSV formats
- Chain of custody logging

## Technologies Used
- Python
- Tkinter
- Pandas
- Matplotlib
- PyPDF
- XML Processing
- Hashlib

## Installation

Install the required dependencies:

```bash
pip install pandas matplotlib pypdf
```

## How to Run

1. Clone or download this repository.
2. Ensure that `docmeta_pro.py` and `docmeta.py` are in the same directory.
3. Install the required dependencies.
4. Run the application:

```bash
python docmeta_pro.py
```

## Project Purpose
This project demonstrates the application of digital forensics concepts in document examination, metadata analysis, file integrity verification, and anomaly detection.

## Disclaimer
This tool is intended for educational and forensic research purposes. Metadata findings and risk scores are indicators for further examination and should not be treated as definitive proof of document tampering.
