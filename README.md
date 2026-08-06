TrustBridge AI 🛡️

AI-Powered Digital Trust & Scam Detection

TrustBridge AI is a machine learning-based cybersecurity application that analyzes website URLs and detects potential scam or phishing risks.

The system extracts URL-based security signals, uses an artificial intelligence model to classify websites, and provides an easy-to-understand Trust Score with risk explanations.

⸻

🚀 Features

* 🔍 AI-powered URL risk analysis
* 🛡️ Trust Score (0–100)
* ⚠️ Scam and phishing risk detection
* 🤖 Machine learning classification
* 📊 AI confidence score
* ⏱️ Real-time analysis time
* 🔎 Technical URL feature breakdown
* 📋 Recent scan history
* 💡 Explanation of why a website is considered safe or risky

⸻

🧠 How It Works

TrustBridge AI follows this process:

1. User enters a website URL
2. The system extracts URL security features
3. Machine learning model analyzes the features
4. The website is classified as:
    * ✅ Likely Legitimate
    * ⚠️ Potentially Suspicious
5. The application generates:
    * Trust Score
    * Risk Level
    * AI Confidence
    * Security explanations

⸻

🤖 Machine Learning Model

Model:

* Random Forest Classifier

The model analyzes URL-based characteristics such as:

* URL length
* HTTPS usage
* IP address detection
* Domain structure
* Subdomains
* Query parameters
* Suspicious file extensions
* Numeric character ratio
* Hyphen usage
* URL entropy

⸻

🛠️ Technologies Used

Frontend

* HTML
* CSS
* JavaScript

Backend

* Python
* Flask

Machine Learning

* Scikit-learn
* Pandas
* Joblib

📂 Project Structure
TrustBridge_AI/

├── index.html

├── app.py

├── feature_extractor.py

├── train_model.py

├── Scam_detection_model.pkl

├── README.md

⚙️ Installation & Running

1. Install dependencies
pip install flask flask-cors pandas scikit-learn joblib requests
2. Start the Flask backend
python app.py
3. Open the application
Open index.html in your browser.

🧪 Example Results
Legitimate Website

Example:

https://www.google.com

Result:

Likely Legitimate
Trust Score: High
Risk Level: Low Risk

Suspicious Website

Example:

http://secure-login-update.com/account/verify.exe

Result:

Potentially Suspicious
Trust Score: Low
Risk Level: High Risk

🎯 Project Goal

TrustBridge AI aims to help users identify suspicious websites before sharing personal or financial information by combining machine learning with explainable cybersecurity analysis.

👩‍💻 Author

Saida Bouklal

Information and Computing Science Student
Xidian University

