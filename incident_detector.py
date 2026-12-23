import json
import sys
from datetime import datetime, timedelta
from collections import defaultdict

class IncidentDetector:
    def __init__(self):
        self.incident_types = {
            'multiple_logins': {
                'description': 'Multiple login attempts from same IP in short time',
                'severity': 'medium',
                'suggested_action': 'Investigate and consider blocking IP'
            },
            'unusual_time_login': {
                'description': 'Login at unusual time',
                'severity': 'low',
                'suggested_action': 'Verify user identity'
            }
        }

    def detect_incidents(self, data):
        incidents = []
        events = data.get('events', [])
        
        # Group events by IP and user
        ip_user_events = defaultdict(list)
        for event in events:
            key = (event['source_ip'], event['user'])
            ip_user_events[key].append(event)
        
        # Check for multiple logins from same IP
        for (ip, user), user_events in ip_user_events.items():
            if len(user_events) > 1:
                # Check time difference between events
                timestamps = [datetime.fromisoformat(e['timestamp'].replace('Z', '+00:00')) 
                              for e in user_events]
                timestamps.sort()
                
                # If first and last event are within 5 minutes, flag as multiple login
                if timestamps[-1] - timestamps[0] <= timedelta(minutes=5):
                    incidents.append({
                        'type': 'multiple_logins',
                        'description': self.incident_types['multiple_logins']['description'],
                        'severity': self.incident_types['multiple_logins']['severity'],
                        'suggested_action': self.incident_types['multiple_logins']['suggested_action'],
                        'timestamp': timestamps[-1].isoformat(),
                        'details': {
                            'ip': ip,
                            'user': user,
                            'count': len(user_events)
                        }
                    })
        
        # Check for unusual time logins
        for event in events:
            timestamp = datetime.fromisoformat(event['timestamp'].replace('Z', '+00:00'))
            hour = timestamp.hour
            if hour < 6 or hour > 22:
                incidents.append({
                    'type': 'unusual_time_login',
                    'description': self.incident_types['unusual_time_login']['description'],
                    'severity': self.incident_types['unusual_time_login']['severity'],
                    'suggested_action': self.incident_types['unusual_time_login']['suggested_action'],
                    'timestamp': timestamp.isoformat(),
                    'details': {
                        'ip': event['source_ip'],
                        'user': event['user'],
                        'time': timestamp.strftime('%H:%M')
                    }
                })
        
        return incidents

    def process_file(self, input_file, output_file):
        with open(input_file, 'r') as f:
            data = json.load(f)
        
        incidents = self.detect_incidents(data)
        
        result = {
            'timestamp': datetime.now().isoformat(),
            'incidents': incidents
        }
        
        with open(output_file, 'w') as f:
            json.dump(result, f, indent=2)

if __name__ == '__main__':
    if len(sys.argv) != 5 or sys.argv[1] != '--input-file' or sys.argv[3] != '--output-file':
        print('Usage: python incident_detector.py --input-file <input.json> --output-file <output.json>')
        sys.exit(1)
    
    detector = IncidentDetector()
    detector.process_file(sys.argv[2], sys.argv[4])