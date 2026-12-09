"""
Global Configuration Settings for Network Attack Forecasting Project.
Centralizes paths, model hyperparameters, database configurations, and Flask app settings.
"""

from pathlib import Path
import os

# Base Paths
BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
RAW_DATA_DIR = DATA_DIR / "raw"
PROCESSED_DATA_DIR = DATA_DIR / "processed"
MODELS_DIR = BASE_DIR / "models" / "saved_models"
DATABASE_PATH = BASE_DIR / "src" / "database" / "network_forecasting.db"

# Detection Model Artifact Paths
DETECTION_DIR = MODELS_DIR / "detection"
DETECTION_MODEL_PATH = DETECTION_DIR / "detection_random_forest.joblib"
DETECTION_LABEL_ENCODER_PATH = DETECTION_DIR / "detection_label_encoder.joblib"
DETECTION_FEATURES_PATH = DETECTION_DIR / "detection_features.json"
DETECTION_IMPUTER_PATH = DETECTION_DIR / "detection_imputer.joblib"
DETECTION_METADATA_PATH = DETECTION_DIR / "detection_model_metadata.json"

# Forecasting Model Artifact Paths (Phase 4)
FORECASTING_DIR = MODELS_DIR / "forecasting"
FORECASTING_MODEL_PATH = FORECASTING_DIR / "random_forest_balanced.joblib"
FORECASTING_METADATA_PATH = FORECASTING_DIR / "forecasting_model_metadata.json"

# Frontend Paths
FRONTEND_DIR = BASE_DIR / "frontend"
TEMPLATES_DIR = FRONTEND_DIR / "templates"
STATIC_DIR = FRONTEND_DIR / "static"


# Secret Key Security Definitions (Phase 8.2.1)
DEV_SECRET_KEY = "dev-insecure-secret-key-change-in-production"
TEST_SECRET_KEY = "test-secret-key-for-testing-only"
LEGACY_HARDCODED_KEY = "cyber-security-attack-forecasting-secret-key"

INSECURE_SECRET_KEYS = {DEV_SECRET_KEY, TEST_SECRET_KEY, LEGACY_HARDCODED_KEY}


class ConfigurationError(ValueError):
    """Raised when application configuration is invalid or missing required security settings."""
    pass


class ConfigMeta(type):
    """
    Metaclass enabling dynamic, environment-aware SECRET_KEY resolution and introspection.
    Ensures Flask's app.config.from_object copies the dynamically evaluated SECRET_KEY.
    """
    @property
    def SECRET_KEY(cls):
        return cls._resolve_secret_key()

    def __dir__(cls):
        return sorted(set(super().__dir__()) | {"SECRET_KEY"})


# Flask Configuration
class Config(metaclass=ConfigMeta):
    """Base application configuration."""
    DEBUG = False
    TESTING = False
    ENV_NAME = "base"
    DATABASE = str(DATABASE_PATH)
    TEMPLATES_FOLDER = str(TEMPLATES_DIR)
    STATIC_FOLDER = str(STATIC_DIR)
    MAX_CONTENT_LENGTH = 128 * 1024 * 1024  # 128 MiB (134,217,728 bytes) maximum request / upload size

    # Detection Model Configuration
    DETECTION_MODEL_PATH = str(DETECTION_MODEL_PATH)
    DETECTION_LABEL_ENCODER_PATH = str(DETECTION_LABEL_ENCODER_PATH)
    DETECTION_FEATURES_PATH = str(DETECTION_FEATURES_PATH)
    DETECTION_IMPUTER_PATH = str(DETECTION_IMPUTER_PATH)
    DETECTION_METADATA_PATH = str(DETECTION_METADATA_PATH)

    # Forecasting Model Configuration
    FORECASTING_MODEL_PATH = str(FORECASTING_MODEL_PATH)
    FORECASTING_METADATA_PATH = str(FORECASTING_METADATA_PATH)

    @classmethod
    def _is_production_mode(cls) -> bool:
        """Determines whether the active configuration or environment is in production mode."""
        if getattr(cls, "ENV_NAME", None) == "production":
            return True
        env_val = (os.environ.get("FLASK_ENV") or os.environ.get("ENV") or os.environ.get("APP_ENV") or "").strip().lower()
        return env_val == "production"

    @classmethod
    def _validate_production_secret(cls, secret: str) -> None:
        """
        Validates that a production secret is set and is not an insecure development/testing placeholder.
        Never prints or logs the secret value.
        """
        if not secret or not secret.strip():
            raise ConfigurationError(
                "SECRET_KEY environment variable is missing or empty. "
                "A secure, unique SECRET_KEY must be configured in production mode."
            )
        if secret.strip() in INSECURE_SECRET_KEYS:
            raise ConfigurationError(
                "Insecure development or legacy placeholder secret key cannot be used in production mode. "
                "Please configure a strong, unique SECRET_KEY in the environment."
            )

    @classmethod
    def _resolve_secret_key(cls) -> str:
        """
        Resolves SECRET_KEY following strict security rules:
        1. Explicit class-level override (if not property descriptor).
        2. Environment variable `SECRET_KEY`.
        3. Strict validation: Fails safely in production if missing or insecure.
        4. Safe non-production fallbacks: DevelopmentConfig uses DEV_SECRET_KEY, TestingConfig uses TEST_SECRET_KEY.
        """
        # 1. Subclass explicit attribute override
        if "SECRET_KEY" in cls.__dict__ and not isinstance(cls.__dict__["SECRET_KEY"], (property, classmethod)):
            explicit_val = cls.__dict__["SECRET_KEY"]
            if cls._is_production_mode():
                cls._validate_production_secret(explicit_val)
            return explicit_val

        # 2. Environment variable resolution
        env_secret = os.environ.get("SECRET_KEY")
        if env_secret and env_secret.strip():
            clean_secret = env_secret.strip()
            if cls._is_production_mode():
                cls._validate_production_secret(clean_secret)
            return clean_secret

        # 3. Production mode enforcement: No fallback allowed
        if cls._is_production_mode():
            raise ConfigurationError(
                "SECRET_KEY environment variable is missing or empty. "
                "A secure, unique SECRET_KEY must be configured in production mode."
            )

        # 4. Safe non-production fallbacks
        if getattr(cls, "TESTING", False) or getattr(cls, "ENV_NAME", None) == "testing":
            return TEST_SECRET_KEY
        return DEV_SECRET_KEY

    @property
    def SECRET_KEY(self):
        """Instance property proxying class-level SECRET_KEY."""
        return self.__class__.SECRET_KEY


class ProductionConfig(Config):
    """
    Production configuration enforcing strict security requirements.
    Fails safely on initialization if SECRET_KEY is missing, empty, or set to an insecure fallback.
    """
    DEBUG = False
    TESTING = False
    ENV_NAME = "production"


class DevelopmentConfig(Config):
    """
    Development configuration with safe development defaults.
    Allows local development without setting an environment variable,
    while preventing silent reuse of the development secret in production.
    """
    DEBUG = True
    ENV_NAME = "development"


class TestingConfig(Config):
    """Testing configuration for unit and integration tests."""
    TESTING = True
    DEBUG = True
    DATABASE = ":memory:"
    ENV_NAME = "testing"


config_by_name = {
    "development": DevelopmentConfig,
    "production": ProductionConfig,
    "testing": TestingConfig,
    "default": DevelopmentConfig,
}


# Model Settings
RANDOM_STATE = 42
TEST_SIZE = 0.2
DEFAULT_MODEL = "random_forest"
