import polars as pl
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler # المقياس المعياري لإبراز الشذوذ
from sklearn.impute import SimpleImputer
import joblib 
import numpy as np
import json
import os

def train_anomaly_detector():
    print("--- 🛡️ CyberTwin: Layer 1 Training (High Sensitivity Mode) ---")
    
    # 1. قراءة البيانات (التي تم تجهيزها عبر preprocess.py)
    file_path = "layer1_clean.csv"
    if not os.path.exists(file_path):
        print(f"Error: {file_path} not found! Please run preprocess.py first.")
        return

    data = pl.read_csv(file_path)
    
    # 2. القائمة الكاملة والمحدثة للميزات (9 ميزات)
    target_cols = [
    'Destination Port', 'Flow Duration', 'Total Length of Fwd Packets', 
    'Init_Win_bytes_forward', 'Bwd Packet Length Std', 'Fwd Packets/s',
    'Bwd Packets/s', 'Total Fwd Packets', 'Fwd IAT Total', 'ACK Flag Count'
]



    
    # تنظيف أسماء الأعمدة لضمان المطابقة
    data.columns = [col.strip() for col in data.columns]
    
    # اختيار الأعمدة وتحويلها لمصفوفة نيمباي
    features = data.select(target_cols)
    X = features.to_numpy().astype(np.float64)
    
    # معالجة القيم غير المنطقية والمفقودة
    # --- Data Cleaning and Robustness Transformation ---
# 1. Handle mathematical inconsistencies: Convert NaNs and infinite values (often caused by 
#    zero-duration flows or calculation errors in network traffic) to 0.0 to ensure 
#    model stability and prevent execution errors.
# 2. Strategic Imputation: Use 'median' imputer to fill any remaining missing values. 
#    Median is chosen over mean to remain robust against outliers (typical in DDoS 
#    or anomaly data), preserving the integrity of the behavioral Baseline.
    X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
    imputer = SimpleImputer(strategy='median')
    X = imputer.fit_transform(X)
    
    # 3. استخدام StandardScaler لزيادة تباعد الهجمات عن البيانات الطبيعية
    scaler = StandardScaler() 
    scaled_features = scaler.fit_transform(X)

    
    # 4. إعداد موديل Isolation Forest بمعايير صارمة جداً
    model = IsolationForest(
        n_estimators=500, 
        contamination=0.30, # نسبة الفلترة الصارمة
        max_samples=0.25,
        random_state=42
    )    
    
    print("Fitting model... please wait.")
    model.fit(scaled_features)
    
    # 5. حفظ الموديل والأدوات المساعدة لعملية الاختبار
    joblib.dump(model, "layer1_anomaly_model.joblib")
    joblib.dump(scaler, "scaler_layer1.joblib")
    joblib.dump(imputer, "imputer_layer1.joblib")
    
    # حفظ Metadata للمطابقة لاحقاً في Layer 2
    metadata = {
        "features": target_cols, 
        "contamination": 0.20,
        "scaler_type": "StandardScaler",
        "model_type": "IsolationForest"
    }
    with open("layer1_metadata.json", "w") as f:
        json.dump(metadata, f, indent=4)

    print("--- ✅ Training Complete! ---")
    print(f"Model trained on {len(target_cols)} features with high sensitivity.")

if __name__ == "__main__":
    train_anomaly_detector()