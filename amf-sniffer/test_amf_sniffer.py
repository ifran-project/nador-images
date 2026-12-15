"""The NG-RAN node's N2 address, kept with each session: RAN UE NGAP ids are unique per NG-RAN node only."""

import unittest

import amf_sniffer
from amf_sniffer import RedisWriter, SnifferStats, ran_n2_address


class FakeRedis:
    """The few Redis calls RedisWriter._store makes, in memory."""

    def __init__(self):
        self.hashes = {}

    def hgetall(self, key):
        return dict(self.hashes.get(key, {}))

    def hget(self, key, field):
        return self.hashes.get(key, {}).get(field)

    def delete(self, key):
        self.hashes.pop(key, None)

    def pipeline(self, transaction=False):
        return self

    def hset(self, key, mapping):
        self.hashes.setdefault(key, {}).update(mapping)

    def execute(self):
        pass


class RanN2Address(unittest.TestCase):
    def test_the_gnb_end_of_the_association(self):
        self.assertEqual(ran_n2_address((("10.0.0.2", amf_sniffer.NGAP_PORT), ("10.0.0.6", 38472))), "10.0.0.6")
        self.assertEqual(ran_n2_address((("10.0.0.6", 9487), ("10.0.0.2", amf_sniffer.NGAP_PORT))), "10.0.0.6")

    def test_none_when_the_amf_end_is_not_clear(self):
        self.assertIsNone(ran_n2_address((("10.0.0.2", 1000), ("10.0.0.6", 2000))))
        self.assertIsNone(ran_n2_address((("10.0.0.2", amf_sniffer.NGAP_PORT), ("10.0.0.6", amf_sniffer.NGAP_PORT))))


class StoredSession(unittest.TestCase):
    def test_the_n2_address_is_stored_with_the_session(self):
        client = FakeRedis()
        session = {"RAN_UE_ID": 1, "AMF_UE_ID": 3, "UL_TEID": "0x1", "DL_TEID": "0x2", "NGAP_SCOPE": "abc",
                   "gnb_n3_ip": "10.0.0.7", "upf_n3_ip": "10.0.0.8", "gnb_n2_ip": "10.0.0.6", "IMSI": "001010000000006"}
        RedisWriter(client, SnifferStats())._store(session)
        ran = client.hashes[amf_sniffer.redis_session_key(session)]
        self.assertEqual((ran["gnb_n2_ip"], ran["gnb_n3_ip"]), ("10.0.0.6", "10.0.0.7"))


if __name__ == "__main__":
    unittest.main()
