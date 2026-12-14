# Viva preparation

**Introduction:** A web app that looks for warning signs in scheme website links and text, gives a 0-100 risk score and explains it.
**Problem:** Fake scheme sites steal money and personal data.
**Objectives:** Detect warning signs, explain them, support three languages.
**Existing vs proposed:** Manual checks or blocklists give little explanation; ours combines ML and rules and shows reasons.
**Architecture:** Browser form, FastAPI backend, detector modules, score, explanation, HTML result.
**Method:** Validate, detect, score, explain, translate.

## The nine features
1. URL scanning: accepts and validates HTTP/HTTPS links.
2. ML detection: classifies the URL text.
3. Keywords: finds phrases such as "free money".
4. Content analysis: finds urgency, payment, private-data and promise patterns in pasted text.
5. HTTPS check: looks at the URL scheme.
6. Warnings: message depends on the risk level.
7. Risk score: adds weighted points.
8. Explanation: rules turn results into sentences.
9. Multilingual: local dictionary for English, Kannada, Hindi.

**Advantages:** simple, explainable, local, no API keys.
**Limitations:** small made-up dataset, English-only text rules, no ownership check.
**Future:** bigger verified data, more languages, a text classifier.

## Questions and answers
1. **What is machine learning?** Computers learning patterns from examples.
2. **Which type do you use?** Supervised classification: examples have labels.
3. **What is TF-IDF?** It scores terms higher when frequent in one item but rare across all items.
4. **What are your terms?** Pieces of 3 to 5 characters from the URL.
5. **Why character pieces?** URLs often join words, and small parts still match.
6. **What is Logistic Regression?** A classifier that weighs features and outputs a probability from 0 to 1.
7. **Why choose it?** Fast, simple and suited to text features.
8. **What is a pipeline?** It joins TF-IDF and the classifier so training and prediction match.
9. **How is the model saved?** With joblib, as model.pkl.
10. **How did you test it?** Whole domains were held out from training.
11. **Is your accuracy reliable?** No. The data is small, made-up and patterned.
12. **What is a confusion matrix?** A table of correct and wrong predictions per class.
13. **Precision and recall?** Precision: how many flagged were right. Recall: how many bad ones were found.
14. **Is the risk score a probability?** No, it is a weighted heuristic.
15. **How is it calculated?** Keywords 25, patterns 30, URL 15, ML 20, no HTTPS 10.
16. **What is HTTPS?** Encrypted communication between browser and site.
17. **Does HTTPS mean genuine?** No. Fake sites can use it too.
18. **What is FastAPI?** A Python framework for building web apps and APIs.
19. **What is Uvicorn?** The server that runs the FastAPI app.
20. **What is Jinja2?** It fills HTML templates with Python values.
21. **GET vs POST?** GET loads a page; POST sends form data.
22. **Is your explanation generative AI?** No, it is rule-based.
23. **How do you prevent SSRF?** Only public IPs are allowed, checked again on every redirect, and we connect to the checked IP.
24. **What is a false positive?** A genuine site wrongly flagged.
25. **Why SQLite?** It stores scan history in one local file with no server.
