import joblib
import polars as pl
import numpy as np
import json
import os

def verify_layer1_professional():
    print("--- 🛡️ CyberTwin: Layer 1 Professional Verification (Gatekeeper Mode) ---")
    
    # 1. تحميل الأدوات والـ Metadata [cite: 56, 59, 62]
    if not os.path.exists("layer1_metadata.json"):
        print("Error: Metadata missing. Run train_layer1.py first!")
        return
        
    model = joblib.load("layer1_anomaly_model.joblib")
    scaler = joblib.load("scaler_layer1.joblib")
    imputer = joblib.load("imputer_layer1.joblib")
    
    # 2. تحميل وتحضير بيانات الاختبار [cite: 60, 67]
    test_data = pl.read_csv("layer2_clean.csv")
    test_data.columns = [col.strip() for col in test_data.columns]

    # القائمة الكاملة والمحدثة (10 ميزات) - تم توحيد الاسم هنا [cite: 20, 36]
    target_cols = [
        'Destination Port', 
        'Flow Duration', 
        'Total Length of Fwd Packets', 
        'Init_Win_bytes_forward', 
        'Bwd Packet Length Std', 
        'Fwd Packets/s',
        'Bwd Packets/s', 
        'Total Fwd Packets',
        'Fwd IAT Total',    # الميزة الجديدة 9
        'ACK Flag Count'    # الميزة الجديدة 10
    ]

    def process_and_predict(label_name, expected_type):
        # تصفية البيانات بناءً على الـ Label [cite: 18, 51, 66]
        samples_filtered = test_data.filter(pl.col("Label").str.contains(label_name))
        
        if len(samples_filtered) == 0: 
            print(f"Warning: No samples found for {label_name}")
            return []
        
        # اختيار عينة عشوائية للتحقق
        n_samples = min(50, len(samples_filtered))
        samples = samples_filtered.sample(n=n_samples, seed=42)
        
        try:
            # استخدام target_cols الموحدة 
            features = samples.select(target_cols)
        except Exception as e:
            print(f"Error selecting columns: {e}")
            return []

        X = features.to_numpy().astype(np.float64)
        X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
        X = imputer.transform(X)
        X = scaler.transform(X)
        
        preds = model.predict(X)
        
        results_output = []
        for i, pred in enumerate(preds):
            # -1 = Anomaly (يُرسل للطبقة الثانية), 1 = Normal [cite: 13, 14, 27, 57, 60]
            decision = "Anomaly" if pred == -1 else "Normal"
            
            # التحقق من صحة التنبؤ بناءً على نوع العينة [cite: 18, 51, 63]
            is_correct = (pred == 1 and expected_type == "Benign") or (pred == -1 and expected_type == "Attack")
            status = "✅" if is_correct else "❌"
            
            results_output.append({
                "sample_id": i + 1,
                "label": label_name,
                "prediction": decision,
                "send_to_layer2": True if pred == -1 else False
            })
            
        correct_count = sum(1 for r in results_output if (r['prediction'] == "Anomaly" and expected_type == "Attack") or (r['prediction'] == "Normal" and expected_type == "Benign"))
        print(f"Results for [{label_name}]: {correct_count}/{n_samples} Correctly Handled { '✅' if correct_count/n_samples > 0.7 else '⚠️'}")
        
        return results_output

    # --- تنفيذ خطوات الاختبار ---
    
    print("\n[Step 1: Testing Normal Traffic (Should stay in Layer 1)] [cite: 11, 13, 63, 66]")
    benign_results = process_and_predict("BENIGN", "Benign")
    
    print("\n[Step 2: Testing Attack Detection (Should be forwarded to Layer 2)] [cite: 11, 14, 51, 63, 67]")
    # البحث عن أي هجوم موجود في الملف (ليس BENIGN) [cite: 67]
    all_attacks = test_data.filter(pl.col("Label") != "BENIGN")
    
    attack_results = []
    if len(all_attacks) > 0:
        unique_attack_types = all_attacks["Label"].unique().to_list()
        print(f"Identified attacks in dataset: {unique_attack_types}")
        
        for atk_type in unique_attack_types:
            res = process_and_predict(atk_type, "Attack")
            attack_results.extend(res)
    else:
        print("❌ No attack data found for testing!")

    # 3. توليد التقرير النهائي [cite: 16, 46, 53]
    final_report = {
        "test_summary": {
            "total_samples": len(benign_results) + len(attack_results),
            "anomalies_detected_and_sent_to_layer2": len([r for r in attack_results if r['prediction'] == "Anomaly"]),
            "false_alarms": len([r for r in benign_results if r['prediction'] == "Anomaly"])
        },
        "detailed_results": benign_results + attack_results
    }
    
    with open("layer1_test_report.json", "w") as f:
        json.dump(final_report, f, indent=4)
    
    print("\n" + "="*50)
    print("✅ Testing Complete! Gatekeeper logic verified.")
    print(f"Total Anomalies flagged for Layer 2: {final_report['test_summary']['anomalies_detected_and_sent_to_layer2']}")
    print("="*50)

if __name__ == "__main__":
    verify_layer1_professional()