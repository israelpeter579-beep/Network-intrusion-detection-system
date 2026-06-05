# train_model.py
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
import joblib
import os
from preprocess import load_data, preprocess

def train():
    # Load and preprocess
    print("Loading data...")
    df = load_data()
    X, y, feature_names = preprocess(df)

    # Split into train and validation sets (hold out 20% for testing)
    from sklearn.model_selection import train_test_split
    X_train, X_val, y_train, y_val = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    # Train Random Forest
    print("Training Random Forest...")
    model = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
    model.fit(X_train, y_train)

    # Evaluate
    y_pred = model.predict(X_val)
    acc = accuracy_score(y_val, y_pred)
    print(f"Validation Accuracy: {acc:.4f}")
    print("Classification Report:")
    label_encoder = joblib.load('models/label_encoder.pkl')
    target_names = label_encoder.classes_
    print(classification_report(y_val, y_pred, target_names=target_names))

    # Save model
    os.makedirs('models', exist_ok=True)
    joblib.dump(model, 'models/ids_rf_model.pkl')
    print("Model saved to models/ids_rf_model.pkl")

if __name__ == '__main__':
    train()