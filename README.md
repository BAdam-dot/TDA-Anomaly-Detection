import numpy as np
import pandas as pd

from ripser import Rips
from sklearn.preprocessing import StandardScaler
from sklearn.decomposition import PCA
from scipy.spatial.distance import pdist, squareform
import matplotlib.pyplot as plt
from scipy.stats import entropy
from collections import deque

# Assume we have a DataFrame 'df' with columns:
# 'vehicle_id', 'timestamp', 'latitude', 'longitude', 'depth', 'speed',
# 'command_integrity', 'comm_frequency', 'packet_loss', 'heading_change',
# 'speed_change', 'depth_change', 'battery_drain_rate'

def preprocess_vehicle_data(vehicle_df):
    # Convert GPS coordinates to x, y coordinates (simplified)
    vehicle_df['x'] = vehicle_df['longitude'] * np.cos(np.radians(vehicle_df['latitude']))
    vehicle_df['y'] = vehicle_df['latitude']

    # Calculate additional features
    vehicle_df['heading_change_rate'] = vehicle_df['heading_change'].diff() / vehicle_df['timestamp'].diff().dt.total_seconds()
    vehicle_df['speed_change_rate'] = vehicle_df['speed_change'].diff() / vehicle_df['timestamp'].diff().dt.total_seconds()
    vehicle_df['depth_change_rate'] = vehicle_df['depth_change'].diff() / vehicle_df['timestamp'].diff().dt.total_seconds()

    # Communication entropy (higher entropy might indicate communication tampering)
    vehicle_df['comm_entropy'] = vehicle_df['comm_frequency'].rolling(window=10).apply(lambda x: entropy(x))

    features = ['x', 'y', 'depth', 'speed', 'command_integrity', 'comm_frequency',
                'packet_loss', 'heading_change_rate', 'speed_change_rate',
                'depth_change_rate', 'battery_drain_rate', 'comm_entropy']

    scaler = StandardScaler()
    data_scaled = scaler.fit_transform(vehicle_df[features].fillna(0))

    pca = PCA(n_components=0.95)
    data_pca = pca.fit_transform(data_scaled)

    return data_pca, vehicle_df

def detect_anomalies(data):
    distances = pdist(data)
    distance_matrix = squareform(distances)

    rips = Rips()
    diagrams = rips.fit_transform(distance_matrix)

    persistence_1 = diagrams[1]
    persistence_lengths = persistence_1[:, 1] - persistence_1[:, 0]

    threshold = np.percentile(persistence_lengths, 97.5)  # 97.5th percentile
    anomalies = np.where(persistence_lengths > threshold)[0]

    return anomalies, persistence_lengths, threshold

def classify_anomaly(vehicle_df, anomaly_index):
    row = vehicle_df.iloc[anomaly_index]
    if row['command_integrity'] < 0.9:
        return "Possible Command Injection"
    elif row['packet_loss'] > 0.2:
        return "Possible DoS Attack"
    elif row['comm_entropy'] > 3:
        return "Possible Communication Tampering"
    elif abs(row['heading_change_rate']) > 1 or abs(row['speed_change_rate']) > 1 or abs(row['depth_change_rate']) > 1:
        return "Possible Hijacking Attempt"
    elif row['battery_drain_rate'] > 2:
        return "Possible Resource Exhaustion Attack"
    else:
        return "Unknown Anomaly"

# Main processing loop
anomalies_dict = {}

for vehicle_id in df['vehicle_id'].unique():
    vehicle_df = df[df['vehicle_id'] == vehicle_id].sort_values('timestamp')

    data_pca, vehicle_df_processed = preprocess_vehicle_data(vehicle_df)

    anomalies, persistence_lengths, threshold = detect_anomalies(data_pca)

    anomaly_times = vehicle_df_processed.iloc[anomalies]['timestamp']
    anomaly_types = [classify_anomaly(vehicle_df_processed, i) for i in anomalies]
    anomalies_dict[vehicle_id] = list(zip(anomaly_times, anomaly_types))

    # Visualize results for each vehicle
    plt.figure(figsize=(12, 6))
    plt.plot(vehicle_df['timestamp'], persistence_lengths)
    plt.axhline(y=threshold, color='r', linestyle='--')
    plt.xlabel('Time')
    plt.ylabel('1-D Persistence Length')
    plt.title(f'Cyber Attack Anomaly Detection for Vehicle {vehicle_id}')
    plt.scatter(anomaly_times, persistence_lengths[anomalies], color='red', s=50)
    for i, txt in enumerate(anomaly_types):
        plt.annotate(txt, (anomaly_times.iloc[i], persistence_lengths[anomalies][i]),
                     xytext=(5, 5), textcoords='offset points', rotation=45, ha='left', va='bottom')
    plt.xticks(rotation=45)
    plt.tight_layout()
    plt.show()

# Print anomalies for all vehicles
for vehicle_id, anomalies in anomalies_dict.items():
    print(f"Potential Cyber Attacks for Vehicle {vehicle_id}:")
    for time, anomaly_type in anomalies:
        print(f"  {time}: {anomaly_type}")
    print()

# Check for coordinated attacks across vehicles
all_anomalies = pd.DataFrame([(vid, time, atype) for vid, anomalies in anomalies_dict.items() for time, atype in anomalies],
                             columns=['vehicle_id', 'timestamp', 'anomaly_type'])
all_anomalies['timestamp'] = pd.to_datetime(all_anomalies['timestamp'])

time_window = pd.Timedelta(minutes=5)
coordinated_attacks = all_anomalies.set_index('timestamp').groupby('anomaly_type').rolling(time_window).count()
coordinated_attacks = coordinated_attacks[coordinated_attacks['vehicle_id'] > 1].dropna()

if not coordinated_attacks.empty:
    print("Potential Coordinated Attacks:")
    print(coordinated_attacks)
else:
    print("No potential coordinated attacks detected.")


# ----------------------------
# Cryptojacking & Replay extension (pages 11–18)
# ----------------------------
# Assume df has columns:
# 'vehicle_id', 'timestamp', 'cpu_usage', 'power_consumption', 'command_id', 'command_timestamp', 'command_sequence'

def preprocess_vehicle_data_crypto(vehicle_df):
    # Calculate rolling statistics for CPU usage and power consumption
    window = 10
    vehicle_df['cpu_mean'] = vehicle_df['cpu_usage'].rolling(window=window).mean()
    vehicle_df['cpu_std'] = vehicle_df['cpu_usage'].rolling(window=window).std()
    vehicle_df['power_mean'] = vehicle_df['power_consumption'].rolling(window=window).mean()
    vehicle_df['power_std'] = vehicle_df['power_consumption'].rolling(window=window).std()

    # Calculate time difference between consecutive commands
    vehicle_df['command_time_diff'] = vehicle_df['command_timestamp'].diff().dt.total_seconds()

    features = ['cpu_mean', 'cpu_std', 'power_mean', 'power_std', 'command_time_diff']

    scaler = StandardScaler()
    data_scaled = scaler.fit_transform(vehicle_df[features].fillna(0))

    pca = PCA(n_components=0.95)
    data_pca = pca.fit_transform(data_scaled)

    return data_pca, vehicle_df

def detect_replay_attacks(vehicle_df):
    command_history = deque(maxlen=100)
    replay_attacks = []
    for idx, row in vehicle_df.iterrows():
        command = (row['command_id'], row['command_sequence'])
        if command in command_history:
            replay_attacks.append(idx)
        command_history.append(command)
    return replay_attacks

def classify_anomaly_crypto(vehicle_df, anomaly_index, replay_attacks):
    row = vehicle_df.iloc[anomaly_index]
    if anomaly_index in replay_attacks:
        return "Possible Replay Attack"
    elif row['cpu_mean'] > 80 and row['power_mean'] > vehicle_df['power_mean'].mean() * 1.5:
        return "Possible Cryptojacking"
    else:
        return "Unknown Anomaly"

# Main processing loop (crypto/replay-aware)
anomalies_dict = {}

for vehicle_id in df['vehicle_id'].unique():
    vehicle_df = df[df['vehicle_id'] == vehicle_id].sort_values('timestamp')

    data_pca, vehicle_df_processed = preprocess_vehicle_data_crypto(vehicle_df)
    anomalies, persistence_lengths, threshold = detect_anomalies(data_pca)
    replay_attacks = detect_replay_attacks(vehicle_df)

    anomaly_times = vehicle_df_processed.iloc[anomalies]['timestamp']
    anomaly_types = [classify_anomaly_crypto(vehicle_df_processed, i, replay_attacks) for i in anomalies]
    anomalies_dict[vehicle_id] = list(zip(anomaly_times, anomaly_types))

    # Visualize: topology plot + CPU/power subplots
    plt.figure(figsize=(12, 6))
    plt.plot(vehicle_df['timestamp'], persistence_lengths)
    if np.isfinite(threshold):
        plt.axhline(y=threshold, color='r', linestyle='--')
    plt.xlabel('Time')
    plt.ylabel('1-D Persistence Length')
    plt.title(f'Cryptojacking and Replay Attack Detection for Vehicle {vehicle_id}')
    plt.scatter(anomaly_times, persistence_lengths[anomalies], color='red', s=50)
    for i, txt in enumerate(anomaly_types):
        plt.annotate(txt, (anomaly_times.iloc[i], persistence_lengths[anomalies][i]),
                     xytext=(5, 5), textcoords='offset points', rotation=45, ha='left', va='bottom')
    plt.xticks(rotation=45)
    plt.tight_layout()
    plt.show()

    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(12, 10), sharex=True)
    ax1.plot(vehicle_df['timestamp'], vehicle_df['cpu_usage'])
    ax1.set_ylabel('CPU Usage (%)')
    ax1.set_title(f'CPU Usage and Power Consumption for Vehicle {vehicle_id}')
    ax2.plot(vehicle_df['timestamp'], vehicle_df['power_consumption'])
    ax2.set_xlabel('Time')
    ax2.set_ylabel('Power Consumption')

    for time, atype in anomalies_dict[vehicle_id]:
        if atype == "Possible Cryptojacking":
            ax1.axvline(x=time, color='r', linestyle='--')
            ax2.axvline(x=time, color='r', linestyle='--')

    plt.tight_layout()
    plt.show()

# Print anomalies and coordinated detection same as above
for vehicle_id, anomalies in anomalies_dict.items():
    print(f"Potential Attacks for Vehicle {vehicle_id}:")
    for time, anomaly_type in anomalies:
        print(f"  {time}: {anomaly_type}")
    print()

all_anomalies = pd.DataFrame([(vid, time, atype) for vid, anomalies in anomalies_dict.items() for time, atype in anomalies],
                             columns=['vehicle_id', 'timestamp', 'anomaly_type'])
all_anomalies['timestamp'] = pd.to_datetime(all_anomalies['timestamp'])

time_window = pd.Timedelta(minutes=5)
coordinated_attacks = all_anomalies.set_index('timestamp').groupby('anomaly_type').rolling(time_window).count()
coordinated_attacks = coordinated_attacks[coordinated_attacks['vehicle_id'] > 1].dropna()

if not coordinated_attacks.empty:
    print("Potential Coordinated Attacks:")
    print(coordinated_attacks)
else:
    print("No potential coordinated attacks detected.")
