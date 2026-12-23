import json
import tempfile
import os
from incident_detector import IncidentDetector

def test_multiple_logins_detection():
    detector = IncidentDetector()
    
    # Test data with multiple logins from same IP within 5 minutes
    test_data = {
        "events": [
            {"timestamp": "2026-12-23T10:00:00Z", "source_ip": "192.168.1.100", "user": "admin", "action": "login", "status": "success"},
            {"timestamp": "2026-12-23T10:04:00Z", "source_ip": "192.168.1.100", "user": "admin", "action": "login", "status": "success"}
        ]
    }
    
    incidents = detector.detect_incidents(test_data)
    assert len(incidents) == 1
    assert incidents[0]['type'] == 'multiple_logins'
    assert incidents[0]['severity'] == 'medium'
    print("✓ Multiple logins detection test passed")

def test_unusual_time_login():
    detector = IncidentDetector()
    
    # Test data with login at unusual time
    test_data = {
        "events": [
            {"timestamp": "2026-12-23T02:00:00Z", "source_ip": "192.168.1.100", "user": "admin", "action": "login", "status": "success"}
        ]
    }
    
    incidents = detector.detect_incidents(test_data)
    assert len(incidents) == 1
    assert incidents[0]['type'] == 'unusual_time_login'
    assert incidents[0]['severity'] == 'low'
    print("✓ Unusual time login test passed")

def test_no_incidents():
    detector = IncidentDetector()
    
    # Test data with no suspicious activity
    test_data = {
        "events": [
            {"timestamp": "2026-12-23T10:00:00Z", "source_ip": "192.168.1.100", "user": "admin", "action": "login", "status": "success"},
            {"timestamp": "2026-12-23T11:00:00Z", "source_ip": "192.168.1.100", "user": "admin", "action": "login", "status": "success"}
        ]
    }
    
    incidents = detector.detect_incidents(test_data)
    assert len(incidents) == 0
    print("✓ No incidents test passed")

def test_mixed_events():
    detector = IncidentDetector()
    
    # Test data with both normal and suspicious activity
    test_data = {
        "events": [
            {"timestamp": "2026-12-23T10:00:00Z", "source_ip": "192.168.1.100", "user": "admin", "action": "login", "status": "success"},
            {"timestamp": "2026-12-23T10:04:00Z", "source_ip": "192.168.1.100", "user": "admin", "action": "login", "status": "success"},
            {"timestamp": "2026-12-23T02:00:00Z", "source_ip": "192.168.1.101", "user": "user1", "action": "login", "status": "success"}
        ]
    }
    
    incidents = detector.detect_incidents(test_data)
    assert len(incidents) == 2
    # Should have one multiple login and one unusual time login
    types = [inc['type'] for inc in incidents]
    assert 'multiple_logins' in types
    assert 'unusual_time_login' in types
    print("✓ Mixed events test passed")

def test_file_processing():
    detector = IncidentDetector()
    
    # Create temporary input file
    test_data = {
        "events": [
            {"timestamp": "2026-12-23T10:00:00Z", "source_ip": "192.168.1.100", "user": "admin", "action": "login", "status": "success"},
            {"timestamp": "2026-12-23T10:04:00Z", "source_ip": "192.168.1.100", "user": "admin", "action": "login", "status": "success"}
        ]
    }
    
    with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
        json.dump(test_data, f)
        input_file = f.name
    
    with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
        output_file = f.name
    
    try:
        detector.process_file(input_file, output_file)
        
        with open(output_file, 'r') as f:
            result = json.load(f)
        
        assert 'incidents' in result
        assert len(result['incidents']) == 1
        assert result['incidents'][0]['type'] == 'multiple_logins'
        print("✓ File processing test passed")
    finally:
        os.unlink(input_file)
        os.unlink(output_file)

if __name__ == '__main__':
    test_multiple_logins_detection()
    test_unusual_time_login()
    test_no_incidents()
    test_mixed_events()
    test_file_processing()
    print("All tests passed!")