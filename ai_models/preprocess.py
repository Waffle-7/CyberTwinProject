import polars as pl
import glob
import os

def process_with_polars(data_folder):
    all_files = glob.glob(os.path.join(data_folder, "*.csv"))
    
    if not all_files:
        print("Error: No CSV files found!")
        return

    # تم توسيع الميزات لتشمل ما ورد في مستند التصميم (صفحة 2)
    target_features = [
    'Destination Port', 'Flow Duration', 'Total Length of Fwd Packets', 
    'Init_Win_bytes_forward', 'Bwd Packet Length Std', 'Fwd Packets/s',
    'Bwd Packets/s', 'Total Fwd Packets',
    'Fwd IAT Total',        # [ميزة جديدة] لكشف التأخير الزمني في هجمات الـ Bot
    'ACK Flag Count',       # [ميزة جديدة] كشف محاولات الاتصال المشبوهة
    'Label'
]


    processed_dfs = []

    for file in all_files:
        print(f"Reading file: {os.path.basename(file)}...")
        
        # تصحيح المسافات هنا (Indentation Fix)
        df = pl.read_csv(file, ignore_errors=True)
        
        # تنظيف أسماء الأعمدة قبل الفلترة
        df = df.rename({col: col.strip() for col in df.columns})

        if df.height > 50000:
            df = df.sample(n=50000, seed=42) 
        
        available = [f for f in target_features if f in df.columns]
        df_filtered = df.select(available)
        processed_dfs.append(df_filtered)

    full_df = pl.concat(processed_dfs)

    # Layer 1: Benign data only (التدريب على السليم فقط) [cite: 66]
    layer1 = full_df.filter(pl.col("Label") == "BENIGN")
    layer1.write_csv("layer1_clean.csv")
    print(f"Layer 1 saved! Rows: {len(layer1)}")

    # Layer 2: All data (للتصنيف المتعدد) [cite: 67]
    full_df.write_csv("layer2_clean.csv")
    print(f"Layer 2 saved! Rows: {len(full_df)}")

if __name__ == "__main__":
    base_path = os.path.join("..", "datasets")
    process_with_polars(base_path)