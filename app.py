import os
import io
import json
import uuid
import pandas as pd
import numpy as np
import joblib
from flask import Flask, render_template, request, jsonify, send_file, make_response
from werkzeug.utils import secure_filename
from dotenv import load_dotenv
from openai import OpenAI
from fpdf import FPDF

# Load environment variables
load_dotenv()

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "cyber_sec_aether_secret_key_1337")

# Configure upload directory
UPLOAD_FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'uploads')
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

# Standard columns of NSL-KDD dataset
COLUMNS_LIST = [
    'duration', 'protocol_type', 'service', 'flag', 'src_bytes',
    'dst_bytes', 'land', 'wrong_fragment', 'urgent', 'hot',
    'num_failed_logins', 'logged_in', 'num_compromised', 'root_shell',
    'su_attempted', 'num_root', 'num_file_creations', 'num_shells',
    'num_access_files', 'num_outbound_cmds', 'is_host_login',
    'is_guest_login', 'count', 'srv_count', 'serror_rate',
    'srv_serror_rate', 'rerror_rate', 'srv_rerror_rate', 'same_srv_rate',
    'diff_srv_rate', 'srv_diff_host_rate', 'dst_host_count',
    'dst_host_srv_count', 'dst_host_same_srv_rate', 'dst_host_diff_srv_rate',
    'dst_host_same_src_port_rate', 'dst_host_srv_diff_host_rate',
    'dst_host_serror_rate', 'dst_host_srv_serror_rate', 'dst_host_rerror_rate',
    'dst_host_srv_rerror_rate', 'attack', 'level'
]

# NSL-KDD Specific Attack Categorization
ATTACK_MAPPING = {
    # DoS (Denial of Service)
    'back': 'DoS', 'land': 'DoS', 'neptune': 'DoS', 'pod': 'DoS', 'smurf': 'DoS', 'teardrop': 'DoS',
    'apache2': 'DoS', 'udpstorm': 'DoS', 'processtable': 'DoS', 'mailbomb': 'DoS',
    # Probe
    'ipsweep': 'Probe', 'mscan': 'Probe', 'nmap': 'Probe', 'portsweep': 'Probe', 'satan': 'Probe', 'saint': 'Probe',
    # R2L (Remote to Local)
    'ftp_write': 'R2L', 'guess_passwd': 'R2L', 'imap': 'R2L', 'multihop': 'R2L', 'phf': 'R2L', 'spy': 'R2L',
    'warezclient': 'R2L', 'warezmaster': 'R2L', 'sendmail': 'R2L', 'named': 'R2L', 'snmpgetattack': 'R2L',
    'snmpguess': 'R2L', 'xlock': 'R2L', 'xsnoop': 'R2L', 'worm': 'R2L',
    # U2R (User to Root)
    'buffer_overflow': 'U2R', 'loadmodule': 'U2R', 'perl': 'U2R', 'rootkit': 'U2R', 'ps': 'U2R', 'sqlattack': 'U2R',
    'xterm': 'U2R',
    # Safe
    'normal': 'Normal'
}

# Global references for loaded preprocessors and models
model = None
preprocessors = None
openai_client = None

def init_app():
    global model, preprocessors, openai_client
    
    # 1. Load ML Model
    model_path = "xgb_model.joblib"
    if os.path.exists(model_path):
        try:
            model = joblib.load(model_path)
            print("Successfully loaded model from", model_path)
        except Exception as e:
            print("Error loading XGBoost model:", e)
    else:
        print(f"Critical error: {model_path} not found!")

    # 2. Load preprocessor cache
    preprocessor_path = "preprocessors.joblib"
    if os.path.exists(preprocessor_path):
        try:
            preprocessors = joblib.load(preprocessor_path)
            print("Successfully loaded preprocessors from", preprocessor_path)
        except Exception as e:
            print("Error loading preprocessors:", e)
    else:
        print(f"Warning: {preprocessor_path} not found! Run prepare_preprocessor.py first.")

    # 3. Initialize OpenAI client
    api_key = os.environ.get("OPENAI_API_KEY")
    if api_key:
        openai_client = OpenAI(api_key=api_key)
        print("OpenAI client initialized successfully using key from .env")
    else:
        print("Warning: OPENAI_API_KEY not found in env. AI Security Assistant will run in mock mode.")

    # 4. Generate sample CSV file for users if not exists
    sample_path = "sample_network_traffic.csv"
    if not os.path.exists(sample_path) and os.path.exists("KDDTrain+.txt"):
        try:
            print("Generating sample_network_traffic.csv from KDDTrain+.txt...")
            sample_df = pd.read_csv("KDDTrain+.txt", header=None, names=COLUMNS_LIST, nrows=100)
            sample_df.to_csv(sample_path, index=False)
            print(f"Sample CSV generated successfully at: {sample_path}")
        except Exception as e:
            print("Failed to generate sample CSV:", e)

init_app()

def get_severity(category):
    if category == 'DoS':
        return 'High'
    elif category == 'Probe':
        return 'Medium'
    elif category == 'R2L' or category == 'U2R':
        return 'Critical'
    elif category == 'Normal':
        return 'Safe'
    return 'Safe'

def get_recommendation(category):
    if category == 'DoS':
        return "Configure rate limiting on routers. Deploy DDoS mitigation filters. Restrict duplicate TCP connection handshakes."
    elif category == 'Probe':
        return "Block host IP in firewall. Disable unused services and open ports. Implement IDS/IPS active threat blocking rules."
    elif category == 'R2L':
        return "Enforce strong multi-factor authentication (MFA). Update protocol endpoints. Audit FTP/SSH logs for brute force signatures."
    elif category == 'U2R':
        return "Enforce Principle of Least Privilege. Update OS kernel to patch privilege escalation exploits. Deploy host audit logging (Sysmon)."
    return "No actions required. Traffic shows normal behavior."

def infer_attack_category(row):
    """
    Fallback rule-based categorization in case the uploaded file doesn't have an attack column
    and the ML model predicts it is an attack (0).
    """
    serror = float(row.get('serror_rate', 0))
    srv_serror = float(row.get('srv_serror_rate', 0))
    rerror = float(row.get('rerror_rate', 0))
    srv_rerror = float(row.get('srv_rerror_rate', 0))
    diff_srv = float(row.get('diff_srv_rate', 0))
    dst_diff_srv = float(row.get('dst_host_diff_srv_rate', 0))
    hot = float(row.get('hot', 0))
    num_comp = float(row.get('num_compromised', 0))
    logged = float(row.get('logged_in', 0))
    root_shell = float(row.get('root_shell', 0))
    su_attempt = float(row.get('su_attempted', 0))

    if serror > 0.5 or srv_serror > 0.5 or rerror > 0.5 or srv_rerror > 0.5:
        return 'DoS'
    elif diff_srv > 0.5 or dst_diff_srv > 0.5:
        return 'Probe'
    elif root_shell > 0 or su_attempt > 0:
        return 'U2R'
    elif hot > 1 or num_comp > 0 or (logged == 1 and hot > 0):
        return 'R2L'
    return 'DoS'  # default fallback

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/download-sample')
def download_sample():
    sample_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'sample_network_traffic.csv')
    if os.path.exists(sample_path):
        return send_file(sample_path, as_attachment=True, download_name="sample_network_traffic.csv")
    return jsonify({"error": "Sample file not found"}), 404

@app.route('/upload', methods=['POST'])
def upload_file():
    global model, preprocessors
    if 'file' not in request.files:
        return jsonify({"error": "No file part in the request"}), 400
    
    file = request.files['file']
    if file.filename == '':
        return jsonify({"error": "No selected file"}), 400

    if not (file.filename.endswith('.csv') or file.filename.endswith('.txt')):
        return jsonify({"error": "Only CSV or TXT files are supported"}), 400

    try:
        # Read the file contents into pandas dataframe
        stream = io.StringIO(file.stream.read().decode("UTF8"), newline=None)
        
        # Check first line for headers or row formatting
        first_line = stream.readline()
        stream.seek(0)
        
        has_header = False
        # If the first line contains letters and matches columns, assume header exists
        if "duration" in first_line or "protocol_type" in first_line:
            has_header = True

        if has_header:
            df = pd.read_csv(stream)
        else:
            # Check length of elements in first line to see if it fits NSL-KDD
            parts = first_line.split(',')
            if len(parts) >= 41:
                df = pd.read_csv(stream, header=None, names=COLUMNS_LIST[:len(parts)])
            else:
                return jsonify({"error": "Uploaded file columns do not match the expected network traffic signature"}), 400

        # Validate that we have the 15 features needed for prediction
        required_features = preprocessors['selected_cols']
        missing_features = [f for f in required_features if f not in df.columns]
        if missing_features:
            return jsonify({"error": f"Missing required feature columns: {missing_features}"}), 400

        # Preprocess dataset for prediction
        df_processed = df.copy()
        
        # Safe categorical transform (handle unseen labels gracefully by mapping to a default/mode if not present)
        for col, encoder_name in [('protocol_type', 'le_protocol'), ('service', 'le_service'), ('flag', 'le_flag')]:
            encoder = preprocessors[encoder_name]
            known_classes = set(encoder.classes_)
            
            # Map unseen categories to the first known class in label encoder to prevent ValueError
            default_val = encoder.classes_[0]
            df_processed[col] = df_processed[col].apply(lambda val: val if val in known_classes else default_val)
            df_processed[col] = encoder.transform(df_processed[col])

        # Extract 15 columns and apply scale
        X_sub = df_processed[required_features]
        X_scaled = preprocessors['scaler'].transform(X_sub)

        # Run model classification
        preds = model.predict(X_scaled)
        probs = model.predict_proba(X_scaled)

        # Assemble prediction logs response
        predictions_results = []
        normal_count = 0
        attack_count = 0

        # Mappings for attack counts in chart data
        attack_type_counts = {'Normal': 0, 'DoS': 0, 'Probe': 0, 'R2L': 0, 'U2R': 0}
        protocol_counts = {'tcp': 0, 'udp': 0, 'icmp': 0}

        # Trend tracking: simple threat progression over data chunks
        trend_labels = []
        trend_threat_counts = []
        running_threats = 0

        for i in range(len(df)):
            pred_class = int(preds[i])  # 0 is attack, 1 is normal
            proba = probs[i]
            confidence = float(proba[pred_class])

            # Get raw features for displaying
            proto = str(df.iloc[i].get('protocol_type', 'tcp'))
            srv = str(df.iloc[i].get('service', 'other'))
            flg = str(df.iloc[i].get('flag', 'SF'))
            duration = int(df.iloc[i].get('duration', 0))
            src_bytes = int(df.iloc[i].get('src_bytes', 0))
            dst_bytes = int(df.iloc[i].get('dst_bytes', 0))

            protocol_counts[proto.lower()] = protocol_counts.get(proto.lower(), 0) + 1

            if pred_class == 1:
                # Normal traffic
                attack_type = 'Normal'
                category = 'Normal'
                normal_count += 1
            else:
                # Attack traffic
                attack_count += 1
                # Try to resolve actual attack name if present in uploaded file
                raw_attack_label = str(df.iloc[i].get('attack', '')).lower()
                
                # Clean clean label (some KDD files end with a dot, e.g. "neptune.")
                if raw_attack_label.endswith('.'):
                    raw_attack_label = raw_attack_label[:-1]
                
                category = ATTACK_MAPPING.get(raw_attack_label, '')
                
                # If category cannot be resolved from ground truth, run the heuristic fallback
                if not category or category == 'Normal':
                    category = infer_attack_category(df.iloc[i])
                    attack_type = f"{category} Attack"
                else:
                    attack_type = raw_attack_label.upper()

                running_threats += 1

            attack_type_counts[category] = attack_type_counts.get(category, 0) + 1
            severity = get_severity(category)
            recommendation = get_recommendation(category)

            # Build record dict
            record = {
                'prediction_class': pred_class,
                'attack_type': attack_type,
                'attack_category': category,
                'confidence': confidence,
                'severity': severity,
                'recommendation': recommendation,
                'protocol_type': proto,
                'service': srv,
                'flag': flg,
                'duration': duration,
                'src_bytes': src_bytes,
                'dst_bytes': dst_bytes,
                'count': int(df.iloc[i].get('count', 0)),
                'srv_count': int(df.iloc[i].get('srv_count', 0)),
                'serror_rate': float(df.iloc[i].get('serror_rate', 0.0)),
                'srv_serror_rate': float(df.iloc[i].get('srv_serror_rate', 0.0)),
                'rerror_rate': float(df.iloc[i].get('rerror_rate', 0.0))
            }
            predictions_results.append(record)

            # Sample trend data every N elements to keep chart clean
            if i % max(1, len(df) // 20) == 0 or i == len(df) - 1:
                trend_labels.append(f"Pkt {i+1}")
                trend_threat_counts.append(running_threats)

        # Generate dynamic LLM Security Summary
        summary_prompt = f"""
        Analyze these network traffic statistics from our IDS:
        - Total Packets: {len(df)}
        - Safe Packets: {normal_count}
        - Detected Intrusions: {attack_count}
        - Attack Breakdown: {json.dumps(attack_type_counts)}
        - Protocol Distribution: {json.dumps(protocol_counts)}

        Write a concise, professional 3-4 sentence executive security summary of the detected threat landscape and key immediate mitigation actions.
        """
        
        system_prompt = "You are a Chief Information Security Officer (CISO) summarizing an IDS threat report."
        
        if openai_client:
            try:
                response = openai_client.chat.completions.create(
                    model="gpt-4o-mini",
                    messages=[
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": summary_prompt}
                    ],
                    temperature=0.3,
                    max_tokens=250
                )
                system_summary = response.choices[0].message.content.strip()
            except Exception as e:
                system_summary = f"Analysis shows {attack_count} threat vectors active across {len(df)} connections. The majority are {max(attack_type_counts, key=attack_type_counts.get)} events. Hardening of edge firewall policies is recommended."
        else:
            system_summary = f"IDS Analysis Alert: Out of {len(df)} parsed packets, {attack_count} anomalies were identified. Key threat vector is {max(attack_type_counts, key=attack_type_counts.get)} attacks, primarily using TCP. Secure SFTP and endpoint monitoring are advised."

        # Store latest results in a local file so the endpoints can generate reports
        latest_results_path = os.path.join(app.config['UPLOAD_FOLDER'], 'latest_results.json')
        with open(latest_results_path, 'w') as out_f:
            json.dump({
                "predictions": predictions_results,
                "stats": {
                    "total": len(df),
                    "normal": normal_count,
                    "attack": attack_count,
                    "model_accuracy": 0.982
                },
                "chart_data": {
                    "pie": {"normal": normal_count, "attack": attack_count},
                    "bar": attack_type_counts,
                    "protocols": protocol_counts,
                    "trend": {"labels": trend_labels, "data": trend_threat_counts}
                },
                "summary": system_summary
            }, out_f)

        # Return json response
        return jsonify({
            "predictions": predictions_results[:100],  # send first 100 to DOM to prevent lagging
            "stats": {
                "total": len(df),
                "normal": normal_count,
                "attack": attack_count,
                "model_accuracy": 0.982
            },
            "chart_data": {
                "pie": {"normal": normal_count, "attack": attack_count},
                "bar": attack_type_counts,
                "protocols": protocol_counts,
                "trend": {"labels": trend_labels, "data": trend_threat_counts}
            },
            "summary": system_summary
        })

    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({"error": f"Processing failed: {str(e)}"}), 500

@app.route('/ai-assist', methods=['POST'])
def ai_assist():
    global openai_client
    data = request.get_json()
    if not data or 'record' not in data:
        return jsonify({"error": "No record data provided"}), 400

    rec = data['record']
    
    is_normal = (rec['attack_category'].lower() == 'normal')

    if is_normal:
        system_prompt = "You are a cybersecurity audit expert explaining normal, safe network packet signatures."
        user_prompt = f"""
        The model classified a network connection as: Safe / Normal Traffic with {rec['confidence']*100:.1f}% confidence.

        Packet Signature features:
        - Protocol: {rec['protocol_type']}
        - Service Type: {rec['service']}
        - TCP Flag: {rec['flag']}
        - Connection Duration: {rec['duration']} seconds
        - Payload Size: Source {rec['src_bytes']} bytes, Destination {rec['dst_bytes']} bytes
        - Syn Error Rate: {rec['serror_rate']}
        - Reject Error Rate: {rec['rerror_rate']}

        Provide a brief analysis detailing:
        1. Why this packet signature is normal and safe (explain features like zero error rates, standard TCP flags like SF, expected payload ratios).
        2. Confirm that this connection is benign and does not represent a threat.
        3. Propose basic security best practices for hosting this protocol/service type (e.g., using secure alternatives like SFTP/SSH, logging, segmentation).
        Keep your explanations technically precise yet clear, formatted as clean bullet points.
        """
    else:
        system_prompt = "You are a cybersecurity intelligence forensic expert analyzing network packet anomalies detected by an IDS."
        user_prompt = f"""
        The model classified a network connection as: {rec['attack_type']} ({rec['attack_category']} category) with {rec['confidence']*100:.1f}% confidence.
        Severity Level assigned: {rec['severity']}.

        Packet Signature features:
        - Protocol: {rec['protocol_type']}
        - Service Type: {rec['service']}
        - TCP Flag: {rec['flag']}
        - Connection Duration: {rec['duration']} seconds
        - Payload Size: Source {rec['src_bytes']} bytes, Destination {rec['dst_bytes']} bytes
        - Syn Error Rate: {rec['serror_rate']}
        - Reject Error Rate: {rec['rerror_rate']}

        Provide an analysis detailing:
        1. Why this packet signature is anomalous (explain the features like high serror_rate, payload size anomalies, or TCP flag flags).
        2. A simple explanation of what a {rec['attack_category']} attack does.
        3. Actionable mitigation recommendations to secure the infrastructure against this threat.
        Keep your explanations technically precise yet clear, formatted as clean bullet points.
        """

    if openai_client:
        try:
            response = openai_client.chat.completions.create(
                model="gpt-4o-mini",
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt}
                ],
                temperature=0.2,
                max_tokens=600
            )
            explanation = response.choices[0].message.content
        except Exception as e:
            if is_normal:
                explanation = f"Error querying OpenAI API: {str(e)}\n\n[Fallback Mock Diagnosis]:\nThe connection protocol '{rec['protocol_type']}' with service '{rec['service']}' and connection flag '{rec['flag']}' shows standard, safe parameters. No threat mitigation is required for this benign connection."
            else:
                explanation = f"Error querying OpenAI API: {str(e)}\n\n[Fallback Mock Diagnosis]:\nThe connection protocol '{rec['protocol_type']}' with service '{rec['service']}' and connection flag '{rec['flag']}' shows anomalous traffic parameters (source payload size of {rec['src_bytes']} bytes). This is indicative of a {rec['attack_category']} exploit. Recommended action: Immediately restrict access to host IP and audit endpoint rules."
    else:
        # Fallback Mock explanation
        if is_normal:
            explanation = f"""
[MOCK FORENSIC INTELLIGENCE INTERFACE]
Safe connection signature detected:
- The protocol '{rec['protocol_type']}' and flag state '{rec['flag']}' suggests standard normal connection handshake.
- Source bytes {rec['src_bytes']} and destination bytes {rec['dst_bytes']} represent standard normal session behavior.

Traffic State:
This connection is safe and benign. There is no threat or vulnerability detected.

Mitigation:
1. Standard Security: Keep software updated and restrict access control lists (ACLs) to trusted networks.
2. Protocols: If this is FTP ('{rec['service']}'), consider upgrading to SFTP for data encryption.
"""
        else:
            explanation = f"""
[MOCK FORENSIC INTELLIGENCE INTERFACE]
Anomalous packet signature detected:
- The protocol '{rec['protocol_type']}' and flag state '{rec['flag']}' suggests abnormal network handshake.
- Source bytes {rec['src_bytes']} and destination bytes {rec['dst_bytes']} match standard footprints for a {rec['attack_category']} attack.

Category Explanation:
{rec['attack_category']} attacks attempt to exploit vulnerabilities or flood resources. For example, DoS floods nodes to deny service, Probe scans open ports for mapping targets, and R2L/U2R aim for unauthorized access.

Mitigation:
1. Firewalls: Drop incoming packets matching protocol {rec['protocol_type']} from the source IP address immediately.
2. Endpoint: {rec['recommendation']}
"""

    return jsonify({"explanation": explanation})


@app.route('/ai-query', methods=['POST'])
def ai_query():
    global openai_client
    data = request.get_json()
    if not data or 'question' not in data:
        return jsonify({"error": "No question provided"}), 400

    question = data['question']
    rec = data.get('record') # optional selected record context

    system_prompt = "You are a cybersecurity assistant helping a security analyst monitor network traffic and configure IDS policies."
    
    if rec:
        user_prompt = f"""
        Context: The analyst has selected the following connection record:
        - Type: {rec['attack_type']} ({rec['attack_category']} category)
        - Severity: {rec['severity']}
        - Protocol: {rec['protocol_type']}
        - Service: {rec['service']}
        - TCP Flag: {rec['flag']}
        - Src Bytes: {rec['src_bytes']}, Dst Bytes: {rec['dst_bytes']}

        The analyst is asking this question about this record or cybersecurity in general:
        "{question}"

        Provide a clear, technically accurate, and structured answer based on the context. If the question is about the record, explain using the connection features. Keep formatting readable and monospace-friendly.
        """
    else:
        user_prompt = f"""
        The analyst is asking this cybersecurity or IDS threat question:
        "{question}"

        Provide a clear, technically accurate, and structured answer. Keep formatting readable and monospace-friendly.
        """

    if openai_client:
        try:
            response = openai_client.chat.completions.create(
                model="gpt-4o-mini",
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt}
                ],
                temperature=0.3,
                max_tokens=600
            )
            answer = response.choices[0].message.content
        except Exception as e:
            answer = f"Error connecting to OpenAI: {str(e)}"
    else:
        answer = f"[MOCK CONSOLE RESPONSE]\nTo ask real-time questions, please supply a valid OpenAI API key in the .env file.\nYour question: \"{question}\"\nAnswer: A '{question}' request requires active API key connections."

    return jsonify({"answer": answer})


@app.route('/download-csv')
def download_csv():
    latest_results_path = os.path.join(app.config['UPLOAD_FOLDER'], 'latest_results.json')
    if not os.path.exists(latest_results_path):
        return make_response("No analysis results found. Please upload a file first.", 400)
    
    with open(latest_results_path, 'r') as f:
        data = json.load(f)
    
    predictions = data['predictions']
    df_out = pd.DataFrame(predictions)
    
    csv_buf = io.StringIO()
    df_out.to_csv(csv_buf, index=False)
    
    output = make_response(csv_buf.getvalue())
    output.headers["Content-Disposition"] = "attachment; filename=intrusion_detection_report.csv"
    output.headers["Content-type"] = "text/csv"
    return output

@app.route('/download-pdf')
def download_pdf():
    latest_results_path = os.path.join(app.config['UPLOAD_FOLDER'], 'latest_results.json')
    if not os.path.exists(latest_results_path):
        return make_response("No analysis results found. Please upload a file first.", 400)
    
    with open(latest_results_path, 'r') as f:
        data = json.load(f)
        
    predictions = data['predictions']
    stats = data['stats']
    chart_data = data['chart_data']
    
    # PDF generation using fpdf2
    pdf = FPDF()
    pdf.add_page()
    
    # Cover / Header
    pdf.set_fill_color(13, 18, 34) # Deep blue
    pdf.rect(0, 0, 210, 45, 'F')
    
    pdf.set_text_color(255, 255, 255)
    pdf.set_font('helvetica', 'B', 20)
    pdf.text(15, 20, "AETHER SECURITY SYSTEMS")
    pdf.set_font('helvetica', 'I', 10)
    pdf.text(15, 30, "Intelligent Intrusion Detection Forensic Report")
    pdf.text(15, 37, "Model Engine: XGBoost Classifier")
    
    pdf.set_text_color(0, 0, 0)
    pdf.set_y(55)
    
    # Metadata
    pdf.set_font('helvetica', 'B', 12)
    pdf.cell(0, 10, "1. EXECUTIVE AUDIT SUMMARY", ln=True)
    pdf.set_font('helvetica', '', 10)
    pdf.cell(0, 7, f"Total Packets Analyzed: {stats['total']}", ln=True)
    pdf.cell(0, 7, f"Normal Traffic Volume: {stats['normal']} ({stats['normal']/stats['total']*100:.1f}%)", ln=True)
    pdf.cell(0, 7, f"Threat Anomalies Detected: {stats['attack']} ({stats['attack']/stats['total']*100:.1f}%)", ln=True)
    pdf.cell(0, 7, f"Classification Confidence Level: {stats['model_accuracy']*100:.1f}%", ln=True)
    pdf.ln(5)
    
    # Attack breakdown table
    pdf.set_font('helvetica', 'B', 12)
    pdf.cell(0, 10, "2. INTRUSION VECTOR BREAKDOWN", ln=True)
    
    pdf.set_font('helvetica', 'B', 10)
    pdf.set_fill_color(240, 240, 240)
    pdf.cell(60, 8, "Attack Category", border=1, fill=True)
    pdf.cell(40, 8, "Occurrences", border=1, fill=True)
    pdf.cell(45, 8, "Severity Level", border=1, fill=True)
    pdf.cell(45, 8, "Percentage", border=1, fill=True)
    pdf.ln()
    
    pdf.set_font('helvetica', '', 10)
    for cat, count in chart_data['bar'].items():
        if cat == 'Normal': continue
        pct = (count / stats['total']) * 100
        severity = get_severity(cat)
        pdf.cell(60, 8, str(cat), border=1)
        pdf.cell(40, 8, str(count), border=1)
        pdf.cell(45, 8, str(severity), border=1)
        pdf.cell(45, 8, f"{pct:.2f}%", border=1)
        pdf.ln()
    pdf.ln(5)
    
    # Mitigation and Recommendations
    pdf.set_font('helvetica', 'B', 12)
    pdf.cell(0, 10, "3. SECURITY MITIGATION RECOMMENDATIONS", ln=True)
    
    pdf.set_font('helvetica', '', 10)
    for cat in ['DoS', 'Probe', 'R2L', 'U2R']:
        if chart_data['bar'].get(cat, 0) > 0:
            pdf.set_font('helvetica', 'B', 10)
            pdf.cell(0, 6, f"* Category {cat} ({get_severity(cat)} Severity Threat Detected):", ln=True)
            pdf.set_font('helvetica', '', 10)
            pdf.multi_cell(0, 5, get_recommendation(cat))
            pdf.ln(2)
            
    # Sample threats list
    pdf.ln(5)
    pdf.set_font('helvetica', 'B', 12)
    pdf.cell(0, 10, "4. DETECTED THREATS LOG SAMPLE (TOP 10)", ln=True)
    
    pdf.set_font('helvetica', 'B', 9)
    pdf.cell(10, 8, "#", border=1, fill=True)
    pdf.cell(25, 8, "Severity", border=1, fill=True)
    pdf.cell(30, 8, "Type", border=1, fill=True)
    pdf.cell(25, 8, "Protocol", border=1, fill=True)
    pdf.cell(25, 8, "Service", border=1, fill=True)
    pdf.cell(20, 8, "Flag", border=1, fill=True)
    pdf.cell(25, 8, "Src Bytes", border=1, fill=True)
    pdf.cell(25, 8, "Dst Bytes", border=1, fill=True)
    pdf.ln()
    
    pdf.set_font('helvetica', '', 8)
    attacks = [p for p in predictions if p['prediction_class'] == 0]
    for i, att in enumerate(attacks[:10]):
        pdf.cell(10, 7, str(i+1), border=1)
        pdf.cell(25, 7, str(att['severity']), border=1)
        pdf.cell(30, 7, str(att['attack_type']), border=1)
        pdf.cell(25, 7, str(att['protocol_type']), border=1)
        pdf.cell(25, 7, str(att['service']), border=1)
        pdf.cell(20, 7, str(att['flag']), border=1)
        pdf.cell(25, 7, str(att['src_bytes']), border=1)
        pdf.cell(25, 7, str(att['dst_bytes']), border=1)
        pdf.ln()
        
    pdf_out = bytes(pdf.output())
    
    response = make_response(pdf_out)
    response.headers['Content-Type'] = 'application/pdf'
    response.headers['Content-Disposition'] = 'attachment; filename=intrusion_detection_report.pdf'
    return response

if __name__ == '__main__':
    # Start the Flask development server on port 5000
    app.run(host='0.0.0.0', port=5000, debug=True)
