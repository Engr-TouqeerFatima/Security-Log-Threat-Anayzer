# Security Log & Threat Intelligence Analyzer

### A Hybrid Rule-Based and Machine Learning Framework for Authentication Anomaly Detection and Security Log Analytics

A research-oriented cybersecurity project exploring hybrid behavioural analytics for identity security monitoring through rule-based indicators and unsupervised machine learning.

## Research Focus

The project investigates how interpretable security rules and machine learning can complement each other to identify unusual authentication and identity-related behaviour.

**Research objectives:**
- Analyse identity and authentication security events.
- Develop behavioural features for user activity profiling.
- Implement rule-based suspicious activity indicators.
- Apply Isolation Forest for anomaly detection.
- Combine detection outputs into a hybrid investigation framework.
- Evaluate detection coverage and method overlap.

## Methodology

1. Dataset acquisition and preprocessing.
2. Exploratory data analysis and feature engineering.
3. Rule-based behavioural detection.
4. Isolation Forest model development.
5. Hybrid detection and investigation prioritisation.
6. Evaluation and interactive visualisation.

## Technology Stack

Python · Pandas · NumPy · Scikit-learn · Isolation Forest · Plotly · Streamlit · Google Colab

## Dataset

**IAM-UEBA Dataset:** [Zenodo](https://zenodo.org/records/22871318)

- Approximately 2.18 million original event records.
- First 300,000 records selected for analysis.
- Identity, login, session and account-management events.

## Dashboard

The Streamlit application provides:
- Executive security overview.
- Authentication and behavioural analytics.
- Machine learning anomaly analysis.
- Hybrid detection comparison.
- Threat investigation and downloadable reports.

---

# 📸 Project Screenshots

### 1. Executive Overview

![Executive Overview](https://raw.githubusercontent.com/Engr-TouqeerFatima/Security-Log-Threat-Anayzer/main/screenshots/01_Executive_Overview.png)

![Full Executive Overview](https://raw.githubusercontent.com/Engr-TouqeerFatima/Security-Log-Threat-Anayzer/main/screenshots/01_Executive_Overviewfull.png)

### 2. Authentication Analytics

![Authentication Analytics](https://raw.githubusercontent.com/Engr-TouqeerFatima/Security-Log-Threat-Anayzer/main/screenshots/02_Authentication_Analytics.png)

### 3. User Behaviour Intelligence

![User Behaviour](https://raw.githubusercontent.com/Engr-TouqeerFatima/Security-Log-Threat-Anayzer/main/screenshots/03_User_Behaviour.png)

### 4. ML Anomaly Analytics

![ML Anomaly Analytics](https://raw.githubusercontent.com/Engr-TouqeerFatima/Security-Log-Threat-Anayzer/main/screenshots/04.%20ML%20Anomaly%20Analytics.png)

![ML Anomaly Analytics Additional View](https://raw.githubusercontent.com/Engr-TouqeerFatima/Security-Log-Threat-Anayzer/main/screenshots/06-04.%20ML%20Anomaly%20Analytics.png)

### 5. Threat Investigation

![Threat Investigation](https://raw.githubusercontent.com/Engr-TouqeerFatima/Security-Log-Threat-Anayzer/main/screenshots/06.%20Threat%20Investigation.png)

### 6. Research & Reports

![Research and Reports](https://raw.githubusercontent.com/Engr-TouqeerFatima/Security-Log-Threat-Anayzer/main/screenshots/07.%20Research%20%26%20Reports.png)

## Research Contribution

A hybrid behavioural analytics framework combining transparent rule-based indicators and unsupervised machine learning to support identity security monitoring.

## Limitations

The dataset has no verified ground-truth attack labels. Anomalies are therefore treated as indicators of unusual behaviour, not confirmed cyberattacks. Evaluation focuses on detection coverage and method overlap rather than classification accuracy.

## Author

**Touqeer Fatima Langah**
Software Engineer | Data Processing Officer (BS-16)

[GitHub Profile](https://github.com/Engr-TouqeerFatima)

## License

MIT License. See [LICENSE](LICENSE). Third-party dataset usage remains subject to its original terms.
