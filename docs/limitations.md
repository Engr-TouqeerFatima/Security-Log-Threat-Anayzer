
# Research Limitations

## 1. Dataset Sampling
The analysis uses the first 300,000 records rather than a random sample of the complete dataset. This may introduce sampling bias.

## 2. Lack of Ground-Truth Labels
The dataset does not provide verified attack labels. Therefore, anomalies cannot be classified as confirmed cyberattacks.

## 3. Unsupervised Learning
Isolation Forest identifies unusual behavioural patterns but does not establish malicious intent.

## 4. Rule-Based Thresholds
Rule-based indicators depend on selected behavioural thresholds. Different thresholds may produce different results.

## 5. Contamination Setting
The Isolation Forest contamination parameter was set to 0.05. This is a model configuration, not a verified estimate of the actual attack rate.

## 6. Evaluation Constraints
Detection coverage and overlap were analysed. Accuracy, precision, recall, F1-score, and false-positive rate were not reported because reliable ground-truth labels were unavailable.

## 7. Generalisability
Findings from the selected dataset sample may not generalise to other organisations or identity platforms.

## 8. Future Work
Future research could include:
- Analysis of the complete dataset.
- Validation using labelled security events.
- Threshold sensitivity analysis.
- Evaluation on additional identity datasets.
- Testing in a real-world security monitoring environment.
