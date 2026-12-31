
# Research Methodology

## 1. Research Approach
This project adopts a data-driven approach to analyse identity and authentication-related security events using rule-based indicators and unsupervised machine learning.

## 2. Dataset Preparation
The IAM-UEBA dataset was obtained from Zenodo. The first 300,000 records were selected for analysis. Data inspection, cleaning, timestamp processing, and feature preparation were performed using Python and Pandas.

## 3. Exploratory Data Analysis
Event distributions, authentication activities, account behaviour, and temporal patterns were examined to understand the dataset.

## 4. Feature Engineering
Behavioural features were generated at the actor level, including:
- Event counts
- Unique sessions
- Unique sources and IP addresses
- Unique actions
- Login, password, and administrative activity
- Activity duration
- Events per hour

## 5. Rule-Based Detection
Transparent behavioural indicators were developed to flag unusual activity involving high event volume, source diversity, IP diversity, action diversity, and administrative activity.

## 6. Machine Learning
An Isolation Forest model was trained using standardised behavioural features to identify observations with unusual patterns.

## 7. Hybrid Detection
Rule-based indicators and machine learning predictions were combined into four categories: No Indicator, Rule-Based Only, ML Anomaly Only, and Both Methods.

## 8. Evaluation
Detection coverage and overlap between methods were examined. Since verified attack labels are unavailable, supervised classification metrics were not calculated.

## 9. Visualisation and Deployment
Results were presented through interactive visualisations and a Streamlit dashboard.

## 10. Reproducibility
The project notebook documents the data processing, feature engineering, detection, evaluation, and visualisation workflow.
