import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from imblearn.over_sampling import SMOTE
import joblib
import warnings
warnings.filterwarnings('ignore')

# 1. تحميل البيانات

print("=" * 50)
print("Step 1: Loading Data")
print("=" * 50)

df = pd.read_csv('layer2_clean.csv')
print(f"Total samples: {len(df)}")
print(f"Features: {df.shape[1] - 1}")

# 2. فحص توزيع البيانات قبل أي شيء

print("\n" + "=" * 50)
print("Step 2: Data Distribution (Before Processing)")
print("=" * 50)

print("\nAttack types and their counts:")
print(df['Label'].value_counts())

# 3. تحويل Labels لأرقام

print("\n" + "=" * 50)
print("Step 3: Label Encoding")
print("=" * 50)

le = LabelEncoder()
df['Label_Encoded'] = le.fit_transform(df['Label'])

print("\nMapping:")
for label, code in zip(le.classes_, range(len(le.classes_))):
    count = len(df[df['Label'] == label])
    print(f"  {code}: {label} ({count} samples)")

# 4. تجهيز X و y

X = df.drop(['Label', 'Label_Encoded'], axis=1)
y = df['Label_Encoded']

# 5. تقسيم البيانات (مهم: قبل SMOTE)

print("\n" + "=" * 50)
print("Step 4: Train/Test Split")
print("=" * 50)

X_train, X_test, y_train, y_test = train_test_split(
    X, y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

print(f"Training samples: {len(X_train)}")
print(f"Testing samples: {len(X_test)}")

# 6. توحيد المقاييس (Scaling)

print("\n" + "=" * 50)
print("Step 5: Feature Scaling")
print("=" * 50)

scaler = StandardScaler()
X_train_scaled = scaler.fit_transform(X_train)
X_test_scaled = scaler.transform(X_test)

print("Scaling completed")

# 7. فحص التوزيع في بيانات التدريب

print("\n" + "=" * 50)
print("Step 6: Training Data Distribution (Before SMOTE)")
print("=" * 50)

train_distribution = pd.Series(y_train).value_counts().sort_index()
print("\nSamples per class in training data:")
for idx, count in train_distribution.items():
    print(f"  {le.classes_[idx]}: {count}")

min_samples = train_distribution.min()
print(f"\nMinimum samples in any class: {min_samples}")

# 8. تطبيق SMOTE بشكل ذكي

print("\n" + "=" * 50)
print("Step 7: Applying SMOTE")
print("=" * 50)

# تحديد k_neighbors بناءً على أقل عدد عينات
if min_samples <= 1:
    print("Warning: Some classes have only 1 sample!")
    print("SMOTE cannot be applied properly.")
    k = 1
elif min_samples <= 5:
    k = min_samples - 1
    print(f"Using k_neighbors = {k} (based on minimum samples)")
else:
    k = 5
    print(f"Using k_neighbors = {k} (default)")

# تحديد الهدف للتضخيم
# نرفع الفئات القليلة فقط
target_count = 2000  # يمكنك تغيير هذا الرقم

strategy = {}
for i in range(len(le.classes_)):
    current_count = np.sum(y_train == i)
    if current_count < target_count:
        strategy[i] = target_count
        print(f"  {le.classes_[i]}: {current_count} -> {target_count}")
    else:
        print(f"  {le.classes_[i]}: {current_count} (no change)")

# تطبيق SMOTE
if len(strategy) > 0:
    try:
        smote = SMOTE(
            sampling_strategy=strategy,
            random_state=42,
            k_neighbors=k
        )
        X_train_balanced, y_train_balanced = smote.fit_resample(X_train_scaled, y_train)
        print(f"\nSMOTE successful!")
        print(f"Samples before: {len(X_train_scaled)}")
        print(f"Samples after: {len(X_train_balanced)}")
    except ValueError as e:
        print(f"\nSMOTE failed: {e}")
        print("Using original data...")
        X_train_balanced, y_train_balanced = X_train_scaled, y_train
else:
    print("\nNo balancing needed.")
    X_train_balanced, y_train_balanced = X_train_scaled, y_train

# 9. التوزيع بعد SMOTE

print("\n" + "=" * 50)
print("Step 8: Training Data Distribution (After SMOTE)")
print("=" * 50)

balanced_distribution = pd.Series(y_train_balanced).value_counts().sort_index()
for idx, count in balanced_distribution.items():
    print(f"  {le.classes_[idx]}: {count}")

# 10. تدريب الموديل

print("\n" + "=" * 50)
print("Step 9: Training Random Forest")
print("=" * 50)

rf_model = RandomForestClassifier(
    n_estimators=100,
    class_weight='balanced',
    random_state=42,
    n_jobs=-1,
    max_depth=20,
    min_samples_split=5
)

print("Training started...")
rf_model.fit(X_train_balanced, y_train_balanced)
print("Training completed!")

# 11. التقييم

print("\n" + "=" * 50)
print("Step 10: Model Evaluation")
print("=" * 50)

y_pred = rf_model.predict(X_test_scaled)

print("\nClassification Report:")
print("-" * 50)
print(classification_report(y_test, y_pred, target_names=le.classes_))

# 12. حفظ الملفات

print("\n" + "=" * 50)
print("Step 11: Saving Files")
print("=" * 50)

joblib.dump(rf_model, 'layer2_attack_classifier.joblib')
joblib.dump(scaler, 'scaler_layer2.joblib')
joblib.dump(le, 'label_encoder_layer2.joblib')

print("Saved: layer2_attack_classifier.joblib")
print("Saved: scaler_layer2.joblib")
print("Saved: label_encoder_layer2.joblib")

# ملخص نهائي

print("\n" + "=" * 50)
print("COMPLETED SUCCESSFULLY!")
print("=" * 50)
print(f"""
Summary:
- Total classes: {len(le.classes_)}
- Training samples (after SMOTE): {len(X_train_balanced)}
- Testing samples: {len(X_test)}
- Model: Random Forest (100 trees)
""")
