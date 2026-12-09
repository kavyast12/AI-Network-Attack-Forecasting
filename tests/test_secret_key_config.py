"""
Unit and Integration Tests for Flask SECRET_KEY Configuration Security (Phase 8.2.1).

Verifies:
1. Environment-provided secret key resolution across all config classes.
2. Missing or empty secret key failure in production mode.
3. Safe development configuration behavior and default fallback.
4. Prevention of accidental production fallback to development, testing, or legacy keys.
5. Strict confidentiality: Error messages never leak the secret key value.
6. Backward compatibility with create_app and existing testing classes.
"""

import os
import unittest
from unittest.mock import patch

from src.app import create_app
from src.config import (
    Config,
    ProductionConfig,
    DevelopmentConfig,
    TestingConfig,
    ConfigurationError,
    DEV_SECRET_KEY,
    TEST_SECRET_KEY,
    LEGACY_HARDCODED_KEY,
    INSECURE_SECRET_KEYS,
)


class TestSecretKeyConfiguration(unittest.TestCase):
    """Test suite evaluating SECRET_KEY security, resolution, and error handling."""

    def setUp(self):
        """Preserve original environment state before each test."""
        self.original_env = os.environ.copy()
        # Clean environment variables that influence config
        for var in ("SECRET_KEY", "FLASK_ENV", "ENV", "APP_ENV"):
            os.environ.pop(var, None)

    def tearDown(self):
        """Restore original environment state after each test."""
        os.environ.clear()
        os.environ.update(self.original_env)

    # =========================================================================
    # 1. Environment-Provided Secret Key
    # =========================================================================

    def test_environment_provided_secret_key_in_production(self):
        """ProductionConfig must use the SECRET_KEY set in the environment."""
        valid_secret = "super-secure-production-secret-key-999!"
        os.environ["SECRET_KEY"] = valid_secret

        self.assertEqual(ProductionConfig.SECRET_KEY, valid_secret)

        # Verify through Flask application factory
        app = create_app(ProductionConfig)
        self.assertEqual(app.config["SECRET_KEY"], valid_secret)
        self.assertFalse(app.config["DEBUG"])
        self.assertFalse(app.config["TESTING"])

    def test_environment_provided_secret_key_in_development(self):
        """DevelopmentConfig must prioritize environment SECRET_KEY when set."""
        custom_dev_secret = "custom-dev-secret-from-env-456"
        os.environ["SECRET_KEY"] = custom_dev_secret

        self.assertEqual(DevelopmentConfig.SECRET_KEY, custom_dev_secret)

        app = create_app(DevelopmentConfig)
        self.assertEqual(app.config["SECRET_KEY"], custom_dev_secret)
        self.assertTrue(app.config["DEBUG"])

    def test_environment_provided_secret_key_in_base_config(self):
        """Base Config must use environment SECRET_KEY when set."""
        custom_base_secret = "custom-base-secret-123"
        os.environ["SECRET_KEY"] = custom_base_secret

        self.assertEqual(Config.SECRET_KEY, custom_base_secret)

        app = create_app(Config)
        self.assertEqual(app.config["SECRET_KEY"], custom_base_secret)

    # =========================================================================
    # 2. Missing Secret Key in Production Mode
    # =========================================================================

    def test_missing_secret_key_in_production_config(self):
        """ProductionConfig must raise ConfigurationError when SECRET_KEY is missing."""
        self.assertNotIn("SECRET_KEY", os.environ)

        with self.assertRaises(ConfigurationError) as ctx:
            _ = ProductionConfig.SECRET_KEY

        self.assertIn("SECRET_KEY environment variable is missing or empty", str(ctx.exception))

        # Verify create_app fails safely during app initialization
        with self.assertRaises(ConfigurationError):
            create_app(ProductionConfig)

    def test_empty_or_whitespace_secret_key_in_production_config(self):
        """ProductionConfig must raise ConfigurationError when SECRET_KEY is empty or whitespace."""
        for empty_val in ("", "   ", "\t\n"):
            with self.subTest(empty_val=repr(empty_val)):
                os.environ["SECRET_KEY"] = empty_val

                with self.assertRaises(ConfigurationError) as ctx:
                    _ = ProductionConfig.SECRET_KEY

                self.assertIn("SECRET_KEY environment variable is missing or empty", str(ctx.exception))

                with self.assertRaises(ConfigurationError):
                    create_app(ProductionConfig)

    def test_missing_secret_key_with_flask_env_production(self):
        """Base Config must fail safely when FLASK_ENV=production and SECRET_KEY is missing."""
        os.environ["FLASK_ENV"] = "production"
        self.assertNotIn("SECRET_KEY", os.environ)

        with self.assertRaises(ConfigurationError) as ctx:
            _ = Config.SECRET_KEY

        self.assertIn("SECRET_KEY environment variable is missing or empty", str(ctx.exception))

        with self.assertRaises(ConfigurationError):
            create_app(Config)

    def test_missing_secret_key_with_env_production(self):
        """Base Config must fail safely when ENV=production and SECRET_KEY is missing."""
        os.environ["ENV"] = "production"
        self.assertNotIn("SECRET_KEY", os.environ)

        with self.assertRaises(ConfigurationError):
            _ = Config.SECRET_KEY

    # =========================================================================
    # 3. Development Configuration Behavior
    # =========================================================================

    def test_development_config_safe_fallback_without_env(self):
        """DevelopmentConfig must safely provide DEV_SECRET_KEY when unset."""
        self.assertNotIn("SECRET_KEY", os.environ)

        self.assertEqual(DevelopmentConfig.SECRET_KEY, DEV_SECRET_KEY)
        self.assertTrue(DevelopmentConfig.DEBUG)

        app = create_app(DevelopmentConfig)
        self.assertEqual(app.config["SECRET_KEY"], DEV_SECRET_KEY)
        self.assertTrue(app.config["DEBUG"])

    def test_base_config_safe_fallback_in_default_mode(self):
        """Base Config without production env flag safely allows local development."""
        self.assertNotIn("SECRET_KEY", os.environ)
        self.assertNotIn("FLASK_ENV", os.environ)

        self.assertEqual(Config.SECRET_KEY, DEV_SECRET_KEY)

        app = create_app(Config)
        self.assertEqual(app.config["SECRET_KEY"], DEV_SECRET_KEY)

    # =========================================================================
    # 4. No Accidental Production Fallback
    # =========================================================================

    def test_no_accidental_production_fallback_with_dev_key(self):
        """ProductionConfig must reject explicit usage of DEV_SECRET_KEY."""
        os.environ["SECRET_KEY"] = DEV_SECRET_KEY

        with self.assertRaises(ConfigurationError) as ctx:
            _ = ProductionConfig.SECRET_KEY

        self.assertIn("Insecure development or legacy placeholder secret key", str(ctx.exception))

        with self.assertRaises(ConfigurationError):
            create_app(ProductionConfig)

    def test_no_accidental_production_fallback_with_test_key(self):
        """ProductionConfig must reject explicit usage of TEST_SECRET_KEY."""
        os.environ["SECRET_KEY"] = TEST_SECRET_KEY

        with self.assertRaises(ConfigurationError) as ctx:
            _ = ProductionConfig.SECRET_KEY

        self.assertIn("Insecure development or legacy placeholder secret key", str(ctx.exception))

        with self.assertRaises(ConfigurationError):
            create_app(ProductionConfig)

    def test_no_accidental_production_fallback_with_legacy_key(self):
        """ProductionConfig must reject the old hard-coded legacy key."""
        os.environ["SECRET_KEY"] = LEGACY_HARDCODED_KEY

        with self.assertRaises(ConfigurationError) as ctx:
            _ = ProductionConfig.SECRET_KEY

        self.assertIn("Insecure development or legacy placeholder secret key", str(ctx.exception))

        with self.assertRaises(ConfigurationError):
            create_app(ProductionConfig)

    def test_no_accidental_fallback_when_flask_env_is_production(self):
        """Base Config with FLASK_ENV=production must reject all insecure keys."""
        os.environ["FLASK_ENV"] = "production"

        for bad_key in INSECURE_SECRET_KEYS:
            with self.subTest(bad_key=bad_key):
                os.environ["SECRET_KEY"] = bad_key

                with self.assertRaises(ConfigurationError):
                    _ = Config.SECRET_KEY

                with self.assertRaises(ConfigurationError):
                    create_app(Config)

    # =========================================================================
    # 5. Security & Confidentiality (No Secret Leaks)
    # =========================================================================

    def test_error_messages_do_not_leak_secret_value(self):
        """Configuration error messages must never print or leak the secret value."""
        sensitive_token = "secret-token-123456789-do-not-leak"
        # Even if someone configures an insecure known key with sensitive prefix
        os.environ["SECRET_KEY"] = DEV_SECRET_KEY

        try:
            _ = ProductionConfig.SECRET_KEY
            self.fail("Expected ConfigurationError was not raised")
        except ConfigurationError as err:
            err_msg = str(err)
            self.assertNotIn(DEV_SECRET_KEY, err_msg)
            self.assertNotIn(sensitive_token, err_msg)

    # =========================================================================
    # 6. TestingConfig & Backward Compatibility
    # =========================================================================

    def test_testing_config_defaults(self):
        """TestingConfig provides expected defaults for unit/integration tests."""
        self.assertNotIn("SECRET_KEY", os.environ)

        self.assertEqual(TestingConfig.SECRET_KEY, TEST_SECRET_KEY)
        self.assertTrue(TestingConfig.TESTING)
        self.assertTrue(TestingConfig.DEBUG)
        self.assertEqual(TestingConfig.DATABASE, ":memory:")

        app = create_app(TestingConfig)
        self.assertEqual(app.config["SECRET_KEY"], TEST_SECRET_KEY)
        self.assertTrue(app.config["TESTING"])

    def test_subclass_explicit_secret_key_override(self):
        """Subclass defining explicit non-insecure SECRET_KEY is respected."""
        class CustomTestConfig(TestingConfig):
            SECRET_KEY = "custom-subclass-secret-key-abc"

        self.assertEqual(CustomTestConfig.SECRET_KEY, "custom-subclass-secret-key-abc")

        app = create_app(CustomTestConfig)
        self.assertEqual(app.config["SECRET_KEY"], "custom-subclass-secret-key-abc")


if __name__ == "__main__":
    unittest.main()
