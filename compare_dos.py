import joblib
import numpy as np
from preprocess import load_data, preprocess

df = load_data()
X, y, _ = preprocess(df)
label_encoder = joblib.load('models/label_encoder.pkl')
FEATURE_NAMES = joblib.load('models/feature_names.pkl')

dos_label = label_encoder.transform(['dos'])[0]
idx = np.where(y == dos_label)[0][0]
real_dos = X[idx]

print("=== REAL DOS SAMPLE (raw values) ===")
for name, val in zip(FEATURE_NAMES, real_dos):
    print(f"{name:35s}: {val:12.6f}")