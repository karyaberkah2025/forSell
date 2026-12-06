from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from engine.graph_memory import GraphMemory


class GraphMemoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "memory.sqlite3"
        self.memory = GraphMemory(self.path)

    def tearDown(self):
        self.memory.close()
        self.temp.cleanup()

    def test_nodes_edges_search_and_reopen_are_persistent(self):
        self.memory.append_node("s1", "source", {"title": "Primary paper"})
        self.memory.append_node("c1", "claim", {"statement": "A measured effect exists"})
        self.memory.append_edge("e1", "c1", "s1", "SUPPORTED_BY", {"locator": "p. 4"})
        self.assertEqual(len(self.memory.neighbors("s1")), 1)
        self.assertEqual(self.memory.search_nodes("measured")[0].node_id, "c1")
        self.memory.close()
        with GraphMemory(self.path) as reopened:
            self.assertEqual(reopened.get_node("c1").content["statement"],
                             "A measured effect exists")
            self.assertEqual(reopened.verify_event_chain(), ())

    def test_node_correction_appends_version_and_preserves_history(self):
        self.memory.append_node("claim-1", "claim", {"statement": "old"})
        self.memory.append_node("claim-1", "claim", {"statement": "corrected"})
        self.assertEqual([n.version for n in self.memory.history("claim-1")], [1, 2])
        self.assertEqual(self.memory.get_node("claim-1", 1).content["statement"], "old")
        self.assertEqual(self.memory.get_node("claim-1").content["statement"], "corrected")

    def test_identical_node_and_edge_writes_are_idempotent(self):
        first = self.memory.append_node("s", "source", {"uri": "urn:s"})
        again = self.memory.append_node("s", "source", {"uri": "urn:s"})
        self.assertEqual(first.version, again.version)
        self.memory.append_node("c", "claim", {"statement": "x"})
        edge = self.memory.append_edge("e", "c", "s", "SUPPORTS")
        self.assertEqual(edge, self.memory.append_edge("e", "c", "s", "SUPPORTS"))
        self.assertEqual(self.memory.verify_event_chain(), ())

    def test_missing_edge_endpoint_is_rejected_atomically(self):
        self.memory.append_node("source", "source", {})
        with self.assertRaises(KeyError):
            self.memory.append_edge("e", "source", "missing", "SUPPORTS")
        self.assertEqual(self.memory.verify_event_chain(), ())

    def test_event_log_cannot_be_updated_or_deleted(self):
        self.memory.append_node("n", "claim", {"statement": "immutable event"})
        with self.assertRaises(Exception):
            self.memory._db.execute("DELETE FROM graph_events")
        self.assertEqual(self.memory.verify_event_chain(), ())


if __name__ == "__main__":
    unittest.main()
