# preprocess.py
import pandas as pd
import numpy as np
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.model_selection import train_test_split
import joblib

# Column names for NSL-KDD
COL_NAMES = [
    "duration", "protocol_type", "service", "flag", "src_bytes",
    "dst_bytes", "land", "wrong_fragment", "urgent", "hot",
    "num_failed_logins", "logged_in", "num_compromised", "root_shell",
    "su_attempted", "num_root", "num_file_creations", "num_shells",
    "num_access_files", "num_outbound_cmds", "is_host_login",
    "is_guest_login", "count", "srv_count", "serror_rate",
    "srv_serror_rate", "rerror_rate", "srv_rerror_rate", "same_srv_rate",
    "diff_srv_rate", "srv_diff_host_rate", "dst_host_count",
    "dst_host_srv_count", "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate", "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate", "dst_host_serror_rate",
    "dst_host_srv_serror_rate", "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate", "label", "difficulty"
]

# Map attack types to 5 main categories
ATTACK_CATEGORIES = {
    'normal': 'normal',
    'back': 'dos', 'land': 'dos', 'neptune': 'dos', 'pod': 'dos',
    'smurf': 'dos', 'teardrop': 'dos', 'mailbomb': 'dos',
    'apache2': 'dos', 'processtable': 'dos', 'udpstorm': 'dos',
    'ipsweep': 'probe', 'nmap': 'probe', 'portsweep': 'probe',
    'satan': 'probe', 'mscan': 'probe', 'saint': 'probe',
    'ftp_write': 'r2l', 'guess_passwd': 'r2l', 'imap': 'r2l',
    'multihop': 'r2l', 'phf': 'r2l', 'spy': 'r2l', 'warezclient': 'r2l',
    'warezmaster': 'r2l', 'sendmail': 'r2l', 'named': 'r2l',
    'snmpgetattack': 'r2l', 'snmpguess': 'r2l', 'xlock': 'r2l',
    'xsnoop': 'r2l', 'worm': 'r2l',
    'buffer_overflow': 'u2r', 'loadmodule': 'u2r', 'perl': 'u2r',
    'rootkit': 'u2r', 'httptunnel': 'u2r', 'ps': 'u2r',
    'sqlattack': 'u2r', 'xterm': 'u2r'
}

def load_data(train_path='data/KDDTrain+.txt', test_path='data/KDDTest+.txt'):
    """Load NSL-KDD train and test data with proper column names."""
    train_df = pd.read_csv(train_path, names=COL_NAMES)
    test_df = pd.read_csv(test_path, names=COL_NAMES)
    # Merge due to some attacks only appearing in training set
    full_df = pd.concat([train_df, test_df], ignore_index=True)
    return full_df

def preprocess(df):
    """
    Clean and encode the dataframe.
    Returns: X (features), y (labels), and fitted encoders for future use.
    """
    # Drop the 'difficulty' column (not needed)
    df = df.drop('difficulty', axis=1)

    # Map labels to 5 categories
    df['label'] = df['label'].map(ATTACK_CATEGORIES)

    # Encode categorical features: protocol_type, service, flag
    cat_cols = ['protocol_type', 'service', 'flag']
    encoders = {}
    for col in cat_cols:
        le = LabelEncoder()
        df[col] = le.fit_transform(df[col])
        encoders[col] = le

    # Separate features and labels
    X = df.drop('label', axis=1)
    y = df['label']

    # Encode labels
    label_encoder = LabelEncoder()
    y = label_encoder.fit_transform(y)

    # Normalize numerical features
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    # Save encoders and scaler for later use in live detection
    joblib.dump(encoders, 'models/cat_encoders.pkl')
    joblib.dump(label_encoder, 'models/label_encoder.pkl')
    joblib.dump(scaler, 'models/scaler.pkl')
    joblib.dump(list(X.columns), 'models/feature_names.pkl')

    return X_scaled, y, X.columns.tolist()

if __name__ == '__main__':
    df = load_data()
    X, y, features = preprocess(df)
    print(f"Features shape: {X.shape}, Labels shape: {y.shape}")
    print("Preprocessing complete. Encoders and scaler saved.")