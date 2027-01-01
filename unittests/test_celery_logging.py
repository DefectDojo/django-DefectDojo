import copy
import logging
from unittest.mock import patch

from django.conf import settings
from django.test import SimpleTestCase, override_settings

from dojo.celery import config_loggers


class TestCeleryLogging(SimpleTestCase):

    def test_worker_loglevel_applies_to_dojo_loggers(self):
        logging_config = copy.deepcopy(settings.LOGGING)
        logging_config["loggers"]["celery"]["level"] = "WARNING"
        logging_config["loggers"]["dojo"]["level"] = "INFO"
        logging_config["loggers"]["dojo.specific-loggers.deduplication"]["level"] = "INFO"

        with override_settings(LOGGING=logging_config, LOG_LEVEL="INFO"), patch("dojo.celery.dictConfig") as dict_config:
            config_loggers(loglevel=logging.WARNING)

        configured_logging = dict_config.call_args.args[0]
        self.assertEqual(logging.WARNING, configured_logging["loggers"]["dojo"]["level"])
        self.assertEqual(logging.WARNING, configured_logging["loggers"]["dojo.specific-loggers.deduplication"]["level"])
        self.assertEqual("WARNING", configured_logging["loggers"]["celery"]["level"])
        self.assertEqual("INFO", logging_config["loggers"]["dojo"]["level"])

    def test_worker_loglevel_preserves_custom_logger_levels(self):
        logging_config = copy.deepcopy(settings.LOGGING)
        logging_config["loggers"]["dojo"]["level"] = "INFO"
        logging_config["loggers"]["dojo.specific-loggers.deduplication"]["level"] = "DEBUG"

        with override_settings(LOGGING=logging_config, LOG_LEVEL="INFO"), patch("dojo.celery.dictConfig") as dict_config:
            config_loggers(loglevel=logging.WARNING)

        configured_logging = dict_config.call_args.args[0]
        self.assertEqual(logging.WARNING, configured_logging["loggers"]["dojo"]["level"])
        self.assertEqual("DEBUG", configured_logging["loggers"]["dojo.specific-loggers.deduplication"]["level"])
