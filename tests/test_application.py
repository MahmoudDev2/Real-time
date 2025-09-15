import unittest
from unittest.mock import patch, MagicMock
import sys
import os
import numpy as np

# Add parent dir to path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

# Mock modules that have side effects on import
sys.modules['flask'] = MagicMock()
sys.modules['flask_socketio'] = MagicMock()

# Patch model loading functions before importing application
patcher_joblib = patch('joblib.load', MagicMock())
patcher_keras = patch('keras.models.load_model', MagicMock())
patcher_pickle = patch('pickle.load', MagicMock())
patcher_dill = patch('dill.load', MagicMock())

patcher_joblib.start()
patcher_keras.start()
patcher_pickle.start()
patcher_dill.start()

# Now import application, its global variables will be mocked where needed
from application import ipInfo, classify, socketio

class TestApplication(unittest.TestCase):

    @patch('application.urlopen')
    def test_ipInfo_success(self, mock_urlopen):
        mock_response = MagicMock()
        mock_response.read.return_value = b'{"country": "US"}'
        mock_urlopen.return_value = mock_response

        country = ipInfo('8.8.8.8')
        self.assertEqual(country, 'US')

    @patch('application.urlopen')
    def test_ipInfo_failure(self, mock_urlopen):
        mock_urlopen.side_effect = Exception("Failed to fetch")
        country = ipInfo('8.8.8.8')
        self.assertIsNone(country)

    @patch('application.classifier')
    @patch('application.predict_fn_rf')
    @patch('application.ipInfo', return_value='US')
    def test_classify(self, mock_ipinfo, mock_predict_fn, mock_classifier):
        mock_classifier.predict.return_value = ['Test Attack']
        # The probability of being malicious is the sum of probabilities of all classes except the first one (Benign)
        mock_predict_fn.return_value = np.array([[0.1, 0.8, 0.1]]) # This will give a proba_risk of 0.9

        # This has 48 features
        features = [0.0] * 39 + ['1.1.1.1', 123, '2.2.2.2', 456, 'TCP', '2023-01-01', '2023-01-01', 'proc', 123]

        with patch.dict('application.__dict__', {'flow_df': MagicMock(), 'src_ip_dict': {}}):
            result = classify(features)

            # The returned list is [flow_count] + record (48) + classification (1) + proba_score (1) + risk (1)
            # So classification is at index 1 + 48 = 49
            self.assertEqual(result[1 + 48], 'Test Attack')
            # proba_score is the max of the probabilities
            self.assertAlmostEqual(result[1 + 48 + 1], 0.8)
            # risk is "Very High"
            self.assertEqual(result[1 + 48 + 2], "<p style=\"color:red;\">Very High</p>")

            socketio.emit.assert_called()

if __name__ == '__main__':
    unittest.main()

# Stop patchers after tests are done
patcher_joblib.stop()
patcher_keras.stop()
patcher_pickle.stop()
patcher_dill.stop()
