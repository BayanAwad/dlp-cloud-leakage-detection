# Detecting Data Leakage in Cloud Storage with Interpretable Machine Learning

**Semester Project · Syrian Private University · Faculty of Artificial Intelligence Engineering · Academic Year 2026–2027**

**Prepared by:** Ghaith Jbili, Bayan Awad, Mohammed Ghazal
**Supervised by:** Dr. Wassim Janeidi, Eng. Jaafar Mahfouz

---

## 📄 Project Report

### [**➡️ Read the current report, Seminar 2 (PDF)**](report/Detecting_Data_Leakage_Report_Final.pdf)

[Word version](report/Detecting_Data_Leakage_Report_Final.docx) · [Seminar 1 report (PDF)](report/Detecting_Data_Leakage_Report.pdf)

The report is the main deliverable of this project. It contains:

| Chapter | Contents |
|---|---|
| **Introduction** | Scientific problem, goal, literature review, practical applications |
| **Chapter 1: Theoretical Study** | Cloud storage and data leakage, threat model and MITRE ATT&CK mapping, data loss prevention, decision trees, imbalanced learning, evaluation metrics, methodological data leakage, and the path from model to cloud service |
| **Chapter 2: Preparing the Work Environment** | Software, dataset, cloud laboratory, simulated employee computers, test procedure |
| **Chapter 3: The Proposed Solution** | Block diagrams and flowcharts of the training, the scoring service, and the server, network and computer detectors |
| **Chapter 4: Results and Comparisons** | Dataset results, 24-hour run, network tests, pilot with employee computers, long test over day and night, limitations |

### Key results (held-out test set, 9,900 events)

| Model | Leakage recall | Precision | F1 | PR-AUC | MCC |
|---|---|---|---|---|---|
| Always "normal" (baseline) | 0.000 | – | 0.000 | 0.311 | 0.000 |
| Reference tree (Harahap & Hasibuan, 2025) | 0.101 | 0.549 | 0.171 | 0.452 | 0.127 |
| **Our final tree (θ\* = 0.416)** | **0.827** | 0.506 | **0.628** | **0.609** | **0.429** |

Our interpretable decision tree detects about **8 times more leakage events** than the reference model, evaluated with a leakage-safe procedure in which the test set is used only once. Even against the article’s tree read with integer codes (as its published splits imply), which reaches recall 0.298 on the same test set, the final tree catches about **2.8 times** as many leakage events.

The price is a high alert rate: about half of all test events raise an alert. No model can exceed an accuracy of 0.743 with the article's nine attributes, or 0.779 with External Destination.

### Cloud laboratory (Seminar 2)

The unchanged tree was connected to a real Nextcloud server with ten simulated users. A network detector and a computer detector were added later.

| Test | Detector | Leaks caught | False alarms | F1 |
|---|---|---|---|---|
| 24-hour run | Tree | 72 of 74 | 39 of 246 | 0.778 |
| Quick test | Tree + network | 18 of 19 | 4 of 81 | 0.878 |
| Live test | Tree + network | 18 of 19 | 0 of 41 | 0.973 |
| Pilot with employee computers | Two of three detectors | 22 of 27 | 13 of 72 | 0.710 |
| Long test, day and night | Tree + network | 46 of 81 | 1 of 239 | 0.719 |
| **Long test, day and night** | **Two of three detectors** | **65 of 81** | **26 of 239** | **0.756** |

The scenarios were written by the project team, the numbers are small, and all machines are containers on one PC. The leaks are labelled test cases with generated files; no real data or people are involved.

---

## 📊 Seminar Presentations

- [**Seminar 2 slides (PDF)**](presentation/Seminar2_Presentation.pdf) · [PowerPoint](presentation/Seminar2_Presentation.pptx)

**Seminar 1**


- [**View the slides (PDF)**](presentation/Detecting_Data_Leakage_Seminar.pdf): opens directly in the browser
- [Download the PowerPoint file (.pptx)](presentation/Detecting_Data_Leakage_Seminar.pptx)

---

## 🧪 Practical Summary (Arabic)

- [**ملخّص القسم العملي — Practical Summary (PDF, Arabic)**](practical/Practical_Summary_AR.pdf): a short summary of the practical work: the idea, the data, the training process and the results.

---

## 💻 Code and Results

| Path | Contents |
|---|---|
| [`leakage_detection.ipynb`](leakage_detection.ipynb) | The full notebook, with outputs |
| [`src/`](src/) | The notebook's experiment as tested Python modules, plus the evasion test |
| [`service/`](service/) | Scoring API, replay of test events, alert dashboard |
| [`cloud/`](cloud/) | Cloud laboratory and the three detectors, see [`cloud/README.md`](cloud/README.md) |
| [`tests/`](tests/) | Automatic tests, including the evaluation-leakage checks |
| [`reports/`](reports/) | Tables and figures of the modules and the cloud tests |
| [`results/`](results/) | Result tables (CSV) and figures (PNG) |
| [`models/final_tree.joblib`](models/) | Trained pipeline with its alarm threshold |
| [`docs/`](docs/) | Code walkthrough and simple guides (English and Arabic) |
| [`data/`](data/) | Where the Kaggle CSV goes (not included, see [`data/README.md`](data/README.md)) |
| [`requirements.txt`](requirements.txt) | Python packages |

### How to run

**Google Colab (easiest):** open `leakage_detection.ipynb` in Colab, run the first cell, upload `Data_Leakage_Detection.csv` when asked, then use *Runtime > Run all*.

**Locally:**

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
# put the CSV in data/raw/ (see data/README.md)
jupyter notebook leakage_detection.ipynb
```

A full run takes about 15 to 20 minutes.

**Modules, tests and service** (with the CSV in `data/raw/`):

```bash
python -m src.train                          # trains and evaluates, about 1 minute
python -m pytest                             # automatic tests
python -m service.replay                     # sends the test events through the scoring API
python -m streamlit run service/dashboard.py # alert dashboard
```

**Tools:** Python, pandas, scikit-learn, imbalanced-learn, XGBoost, matplotlib, Google Colab, FastAPI, Streamlit, Docker, Nextcloud, nginx, Zeek.

---

## Reference article

P. Harahap and M. S. Hasibuan, "Detecting data leakage in cloud storage using decision tree classification," *Journal of Information Systems and Informatics*, vol. 7, no. 3, pp. 2516–2534, Sep. 2025, doi: [10.51519/journalisi.v7i3.1215](https://doi.org/10.51519/journalisi.v7i3.1215).
