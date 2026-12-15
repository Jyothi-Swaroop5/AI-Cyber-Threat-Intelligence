import os
import numpy as np
import tensorflow as tf
import gymnasium as gym

from gymnasium import spaces
from stable_baselines3 import PPO
from tensorflow.keras import Model
from tensorflow.keras.layers import Input, Dense
from pathlib import Path


# Model storage folder
BASE_DIR = Path(__file__).parent
MODELS_DIR = BASE_DIR / "models"
MODELS_DIR.mkdir(exist_ok=True)

np.random.seed(42)
tf.random.set_seed(42)


# PPO training environment
class CyberSecurityEnv(gym.Env):

    def __init__(self, task):
        super().__init__()

        self.task = task

        self.observation_space = spaces.Box(
            low=0, high=1,
            shape=(6,),
            dtype=np.float32
        )

        self.action_space = spaces.Discrete(3)
        self.state = np.zeros(6, dtype=np.float32)
        self.true_risk = 0

    def reset(self, seed=None, options=None):
        super().reset(seed=seed)

        self.true_risk = int(
            self.np_random.choice(
                [0, 1, 2],
                p=[0.5, 0.3, 0.2]
            )
        )

        mean = [0.10, 0.45, 0.85][self.true_risk]

        self.state = np.clip(
            self.np_random.normal(mean, 0.12, size=6),
            0, 1
        ).astype(np.float32)

        return self.state, {}

    def step(self, action):

        reward = (
            2.0 if int(action) == self.true_risk else -2.0
        )

        if (
            self.task == "response"
            and int(action) == 2
            and self.true_risk == 0
        ):
            reward -= 1.0

        return self.state, reward, True, False, {}


# Train three PPO agents
print("Training PPO agents...")

tasks = ["detection", "response", "monitoring"]
seeds = [11, 22, 33]

for index, (task, seed) in enumerate(zip(tasks, seeds), start=1):

    env = CyberSecurityEnv(task)

    agent = PPO(
        "MlpPolicy",
        env,
        verbose=0,
        n_steps=128,
        batch_size=64,
        learning_rate=3e-4,
        seed=seed
    )

    agent.learn(total_timesteps=3000)

    agent.save(str(MODELS_DIR / f"agent{index}"))

    print(f"Agent {index} saved successfully.")

    env.close()


# Train Autoencoder
print("Training Autoencoder...")

benign_data = np.clip(
    np.random.normal(0.15, 0.08, size=(4000, 6)),
    0,
    1
).astype(np.float32)

input_layer = Input(shape=(6,))

encoded = Dense(4, activation="relu")(input_layer)
encoded = Dense(2, activation="relu")(encoded)

decoded = Dense(4, activation="relu")(encoded)
decoded = Dense(6, activation="sigmoid")(decoded)

autoencoder = Model(input_layer, decoded)

autoencoder.compile(
    optimizer="adam",
    loss="mse"
)

autoencoder.fit(
    benign_data,
    benign_data,
    epochs=8,
    batch_size=64,
    validation_split=0.1,
    verbose=0
)

# Calculate anomaly threshold
calibration_reconstruction = autoencoder.predict(
    benign_data[:800],
    verbose=0
)

calibration_errors = np.mean(
    (benign_data[:800] - calibration_reconstruction) ** 2,
    axis=1
)

anomaly_threshold = max(
    float(np.percentile(calibration_errors, 95)),
    1e-8
)

# Save Autoencoder and threshold
autoencoder.save(MODELS_DIR / "autoencoder.keras")

np.save(
    MODELS_DIR / "anomaly_threshold.npy",
    anomaly_threshold
)

print("Autoencoder saved successfully.")
print("All models trained and saved successfully!")