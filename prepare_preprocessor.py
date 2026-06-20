import pandas as pd
import numpy as np
from sklearn.preprocessing import LabelEncoder, StandardScaler
import joblib
import os

def main():
    print("Loading KDDTrain+.txt...")
    train_path = "KDDTrain+.txt"
    
    if not os.path.exists(train_path):
        print(f"Error: {train_path} not found!")
        return

    # Define all 43 columns of NSL-KDD
    columns_list = [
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

    df = pd.read_csv(train_path, header=None, names=columns_list)
    
    # 15 features selected in the notebook
    selected_cols = [
        'duration', 'protocol_type', 'service', 'flag', 'src_bytes',
        'dst_bytes', 'wrong_fragment', 'hot', 'logged_in', 'num_compromised',
        'count', 'srv_count', 'serror_rate', 'srv_serror_rate', 'rerror_rate'
    ]

    print("Fitting LabelEncoders...")
    # Fit independent label encoders for the categorical features
    le_protocol = LabelEncoder().fit(df['protocol_type'])
    le_service = LabelEncoder().fit(df['service'])
    le_flag = LabelEncoder().fit(df['flag'])

    # Transform categorical features in training set to fit scaler
    df_transformed = df.copy()
    df_transformed['protocol_type'] = le_protocol.transform(df['protocol_type'])
    df_transformed['service'] = le_service.transform(df['service'])
    df_transformed['flag'] = le_flag.transform(df['flag'])

    print("Fitting StandardScaler on the 15 features...")
    # Select only the 15 features and scale
    X_train_sub = df_transformed[selected_cols]
    scaler = StandardScaler().fit(X_train_sub)

    # Save encoders, scaler, selected columns, and class information
    preprocessors = {
        'le_protocol': le_protocol,
        'le_service': le_service,
        'le_flag': le_flag,
        'scaler': scaler,
        'selected_cols': selected_cols
    }

    joblib.dump(preprocessors, "preprocessors.joblib")
    print("Preprocessors cached successfully to 'preprocessors.joblib'!")
    
    # Quick sanity check on the loaded model and preprocessor
    try:
        model = joblib.load("xgb_model.joblib")
        print("Loaded xgb_model.joblib successfully!")
        
        # Test encode a dummy row
        test_row = pd.DataFrame([{
            'duration': 0,
            'protocol_type': 'tcp',
            'service': 'ftp_data',
            'flag': 'SF',
            'src_bytes': 491,
            'dst_bytes': 0,
            'wrong_fragment': 0,
            'hot': 0,
            'logged_in': 0,
            'num_compromised': 0,
            'count': 2,
            'srv_count': 2,
            'serror_rate': 0.0,
            'srv_serror_rate': 0.0,
            'rerror_rate': 0.0
        }])
        
        # Preprocess the dummy row
        test_row_transformed = test_row.copy()
        test_row_transformed['protocol_type'] = le_protocol.transform(test_row['protocol_type'])
        test_row_transformed['service'] = le_service.transform(test_row['service'])
        test_row_transformed['flag'] = le_flag.transform(test_row['flag'])
        
        X_scaled = scaler.transform(test_row_transformed[selected_cols])
        pred = model.predict(X_scaled)[0]
        proba = model.predict_proba(X_scaled)[0]
        
        # Classes: 0 is attack, 1 is normal
        pred_label = "attack" if pred == 0 else "normal"
        print(f"Sanity Check Prediction: {pred_label} (class {pred}), probabilities: {proba}")
        
    except Exception as e:
        print("Warning - sanity check failed:", e)

if __name__ == "__main__":
    main()
