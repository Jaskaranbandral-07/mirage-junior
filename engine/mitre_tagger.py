import json
import os

_BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class MitreTagger:
    def __init__(self, mapping_file=None):
        path = mapping_file or os.path.join(_BASE_DIR, "config", "mitre_mapping.json")
        with open(path, "r", encoding="utf-8") as f:
            self.mapping = json.load(f)

    def get_technique(self, behavior):
        """Returns technique ID, name, and tactic based on behavior."""
        return self.mapping.get(behavior, None)
