import json
import os
import string
import sys
import shutil
import pytest
import random
from tempfile import TemporaryDirectory
from itertools import pairwise

code_root = os.path.realpath(__file__).replace("\\", "/").split("/tests/")[0]
test_root = code_root + "/tests/"
test_dir = __file__.replace(".py", "")
sys.path.append(code_root)

from fwjobs import FwJobs

request = {
    "entity": "agent",
    "message": "add-tunnel",
    "params": {
        "dev_id": "pci:0000:13:00.00",
        "dst": "192.168.84.184",
        "dstPort": "4789",
        "encryption-mode": "psk",
        "ipsec": {
            "local-sa": {
                "crypto-alg": "aes-cbc-128",
                "crypto-key": "745504969b03964f92534b52f9e34d1e",
                "integr-alg": "sha-256-128",
                "integr-key": "cf6d57cde65e5403c5848f15aaf8d082",
                "spi": 32,
            },
            "remote-sa": {
                "crypto-alg": "aes-cbc-128",
                "crypto-key": "1166f9959dd1fcb28e8ea133239e235c",
                "integr-alg": "sha-256-128",
                "integr-key": "3f06d0176b4a81b3bd235f13ed9eb0af",
                "spi": 33,
            },
        },
        "loopback-iface": {
            "addr": "10.100.0.32/31",
            "mac": "02:00:27:fd:00:20",
            "mtu": 1500,
            "multilink": {"labels": ["5e78d448b6afaa390300c06a"]},
            "ospf-cost": "100",
            "ospf-dead-timer": 40,
            "ospf-hello-timer": 10,
            "routing": "ospf",
            "tcp-mss-clamp": 1310,
        },
        "remoteBandwidthMbps": {"rx": 100, "tx": 100},
        "src": "192.168.84.183",
        "srcPort": "4789",
        "tunnel-id": 15,
    },
}

class TestJobs:
    @pytest.mark.parametrize(
        "jobs_db,filter,expected_count",
        [
            (f"{test_dir}/.jobs.sqlite.good", None, 16),
            #  empty list
            (f"{test_dir}/.jobs.sqlite.good", [], 16),
            #  one available, one not available
            (f"{test_dir}/.jobs.sqlite.good", ["96123", "96123112"], 1),
            #  one available, one not available (available second)
            (f"{test_dir}/.jobs.sqlite.good", ["1234", "96123"], 1),
            #  two available
            (f"{test_dir}/.jobs.sqlite.good", ["96123", "96122"], 2),
            #  two not available
            (f"{test_dir}/.jobs.sqlite.good", ["1234", "12345"], 0),
            #  database with one job which has 'created_at' field missing
            (f"{test_dir}/.jobs.sqlite.bad", None, 16),
        ],
    )
    def test_dump(self, jobs_db, filter, expected_count):
        with FwJobs(jobs_db) as jobs:
            assert jobs is not None
            res = jobs.dump() if not filter else jobs.dump(filter)
            assert len(res) == expected_count

    @pytest.mark.parametrize(
        "jobs_db",
        [(f"{test_dir}/.jobs.sqlite.good"), (f"{test_dir}/.jobs.sqlite.bad")],
    )
    def test_with_predefined_job_ids(self, jobs_db):
        jobs = FwJobs(jobs_db)
        predefined_job_ids = jobs.get_job_ids_by_request(
            ["upgrade-device-sw", "upgrade-linux-sw"]
        )
        res = jobs.dump(predefined_job_ids)

        assert len(res) == 16

    @pytest.mark.parametrize(
        "jobs_db",
        [(f"{test_dir}/.jobs.sqlite.good"), (f"{test_dir}/.jobs.sqlite.bad")],
    )
    def test_dumps(self, jobs_db):
        jobs = FwJobs(jobs_db)

        res = jobs.dumps()
        assert type(res) == str

        res2 = json.loads(res)
        assert type(res2) == list
        assert len(res2) == 16

    def test_dump_correct_order(self):
        jobs_db = f"{test_dir}/.jobs.sqlite.good"
        with FwJobs(jobs_db) as jobs:
            res = jobs.dump()
            assert len(res) == 16
            print(res)
            for prev, curr in pairwise(res):
                change = curr["timestamp"] - prev["timestamp"]
                assert change > 0

    @pytest.fixture(scope="function")
    def my_setup_teardown(self):
        """
        Setup and teardown for a good jobs database manipulation.
        """
        print("\n-- Setup --")
        # Perform setup actions here
        orig_db = ".jobs.sqlite.good"
        dest_db = f"{orig_db}_" + "".join(
            random.choices(string.ascii_uppercase + string.digits, k=7)
        )
        with TemporaryDirectory() as tmp_dir:
            setup_data = shutil.copy2(f"{test_dir}/{orig_db}", f"{tmp_dir}/{dest_db}")
            print(f"==> Using temporary jobs database {setup_data}")
            yield setup_data  # Provide data to the test, if needed
            print("\n-- Teardown --")

    def test_slash(self, my_setup_teardown):

        jobs_db = my_setup_teardown
        print("Running test with setup data:", jobs_db)

        jobs = FwJobs(jobs_db)

        jobs.start_recording("3256237/2", request, "test activity")

        jobs.stop_recording("3256237/2", {"ok": 1})

        filter = ["3256237/2"]

        res = jobs.dump(filter)

        assert len(res) == 1

    def test_add_job_and_clean(self, my_setup_teardown):

        jobs_db = my_setup_teardown
        print("Running test with setup data:", jobs_db)

        jobs = FwJobs(jobs_db)
        jobs.log.warning = print

        assert jobs.current_job_id == None
        assert jobs.job_ids.__len__() == 16
        res = jobs.dump()
        assert len(res) == 16

        jobs.start_recording("3256237/2", request, "test activity")
        assert jobs.current_job_id == "3256237/2"
        jobs.stop_recording("3256237/2", {"ok": 1})
        # check job rotation done successfully
        assert jobs.job_ids.__len__() == 16

        jobs.clean()
        assert jobs.current_job_id == None
        assert jobs.job_ids.__len__() == 0

        res = jobs.dump()
        assert len(res) == 0

        # old job should no longer be there, after cleanup
        filter = ["3256237/2"]
        res = jobs.dump(filter)
        assert len(res) == 0

    def test_clean_and_add_job(self, my_setup_teardown):
        jobs_db = my_setup_teardown
        print("Running test with setup data:", jobs_db)

        jobs = FwJobs(jobs_db)
        jobs.log.warning = print

        assert jobs.current_job_id == None
        assert jobs.job_ids.__len__() == 16
        res = jobs.dump()
        assert len(res) == 16

        jobs.clean()
        assert jobs.current_job_id == None
        assert jobs.job_ids.__len__() == 0
        res = jobs.dump()
        assert len(res) == 0

        jobs.start_recording("3256237/2", request, "test activity")
        assert jobs.current_job_id == "3256237/2"
        jobs.stop_recording("3256237/2", {"ok": 1})

        assert jobs.job_ids.__len__() == 1
        res = jobs.dump()
        assert len(res) == 1
        filter = ["3256237/2"]
        res = jobs.dump(filter)
        assert len(res) == 1

    @pytest.fixture(scope="function")
    def my_tmp_setup_teardown(self):
        """
        Setup and teardown for temporary jobs database manipulation.
        """
        print("\n-- Setup --")
        # Perform setup actions here
        with TemporaryDirectory() as tmp_dir:
            setup_data = f"{tmp_dir}/tmp_db_" + "".join(
                random.choices(string.ascii_uppercase + string.digits, k=7)
            )
            print(f"==> Using temporary jobs database {setup_data}")
            yield setup_data  # Provide data to the test, if needed
            print("\n-- Teardown --")
            # Perform teardown actions here

    def test_clean_empty_db(self, my_tmp_setup_teardown):
        """
        Test to verify the empty jobs db can be deleted
        """
        jobs_db = my_tmp_setup_teardown
        print("Running test with setup data:", jobs_db)

        jobs = FwJobs(jobs_db)
        jobs.log.warning = print

        assert jobs.current_job_id == None
        assert jobs.job_ids.__len__() == 0
        res = jobs.dump()
        assert len(res) == 0

        jobs.clean()
        assert jobs.current_job_id == None
        assert jobs.job_ids.__len__() == 0
        res = jobs.dump()
        assert len(res) == 0

    def test_record_success(self, my_tmp_setup_teardown):
        """
        Test to verify a happy path to record a job
        """

        jobs_db = my_tmp_setup_teardown
        print("Running test with setup data:", jobs_db)

        jobs = FwJobs(jobs_db)
        jobs.log.warning = print

        assert jobs.current_job_id == None
        assert jobs.job_ids.__len__() == 0
        res = jobs.dump()
        assert len(res) == 0

        jobs.start_recording("3256237/2", request, "test activity")
        assert jobs.current_job_id == "3256237/2"
        jobs.stop_recording("3256237/2", {"ok": 1})

        assert jobs.job_ids.__len__() == 1
        res = jobs.dump()
        assert len(res) == 1
        filter = ["3256237/2"]
        res = jobs.dump(filter)
        assert len(res) == 1

    def test_db_clean(self, my_tmp_setup_teardown):
        """
        Test to verify that after deleting db externally, the jobs instance stays in sync
        """

        jobs_db = my_tmp_setup_teardown
        print("Running test with setup data:", jobs_db)

        jobs = FwJobs(jobs_db)
        jobs.log.warning = print

        assert jobs.current_job_id == None
        assert jobs.job_ids.__len__() == 0
        res = jobs.dump()
        assert len(res) == 0

        jobs.start_recording("3256237/2", request, "test activity")
        assert jobs.current_job_id == "3256237/2"
        jobs.stop_recording("3256237/2", {"ok": 1})

        assert jobs.job_ids.__len__() == 1
        res = jobs.dump()
        assert len(res) == 1
        filter = ["3256237/2"]
        res = jobs.dump(filter)
        assert len(res) == 1

        # clean the database using another instance of jobs
        with FwJobs(jobs_db) as another_jobs:
            another_jobs.clean()

        res = jobs.dump()
        assert len(res) == 0
        filter = ["3256237/2"]
        res = jobs.dump(filter)
        assert len(res) == 0

    def test_rotation_success(self, my_tmp_setup_teardown):
        """
        Test to verify a happy path to rotate jobs database
        """

        jobs_db = my_tmp_setup_teardown
        print("Running test with setup data:", jobs_db)

        jobs = FwJobs(jobs_db)
        jobs.log.warning = print
        # overwrite max stored jobs
        jobs.max_stored_jobs = 2

        assert jobs.current_job_id == None
        assert jobs.job_ids.__len__() == 0
        res = jobs.dump()
        assert len(res) == 0

        # Add job #1
        jobs.start_recording("1", request, "test activity #1")
        assert jobs.current_job_id == "1"
        jobs.stop_recording("1", {"ok": 1})
        assert jobs.job_ids.__len__() == 1

        # Add job #2
        jobs.start_recording("2", request, "test activity #2")
        assert jobs.current_job_id == "2"
        jobs.stop_recording("2", {"ok": 1})
        assert jobs.job_ids.__len__() == 2

        # Add job #3, check rotation done right
        jobs.start_recording("3", request, "test activity #3")
        assert jobs.current_job_id == "3"
        jobs.stop_recording("3", {"ok": 1})
        # after adding new job and rotation, the total number of jobs should
        # not exceed 2
        assert jobs.job_ids.__len__() == 2
        # old job should no longer be there, after rotation
        filter = ["1"]
        res = jobs.dump(filter)
        assert len(res) == 0

        # last added job should be there, after rotation
        filter = ["3"]
        res = jobs.dump(filter)
        assert len(res) == 1

    def test_rotation_success_chronologically(self, my_tmp_setup_teardown):
        """
        Test to verify a the oldest (by timestamp) jobs gets deleted
        during rotation
        """

        jobs_db = my_tmp_setup_teardown
        print("Running test with setup data:", jobs_db)

        jobs = FwJobs(jobs_db)
        jobs.log.warning = print
        # overwrite max stored jobs
        jobs.max_stored_jobs = 2

        assert jobs.current_job_id == None
        assert jobs.job_ids.__len__() == 0
        res = jobs.dump()
        assert len(res) == 0

        # Add job #3
        job_id = "3"
        jobs.start_recording(job_id, request, f"test activity #{job_id}")
        assert jobs.current_job_id == job_id
        jobs.stop_recording(job_id, {"ok": 1})
        assert jobs.job_ids.__len__() == 1

        # Add job #2
        job_id = "2"
        jobs.start_recording(job_id, request, f"test activity #{job_id}")
        assert jobs.current_job_id == job_id
        jobs.stop_recording(job_id, {"ok": 1})
        assert jobs.job_ids.__len__() == 2

        # Add job #3, check rotation done right
        job_id = "1"
        jobs.start_recording(job_id, request, f"test activity #{job_id}")
        assert jobs.current_job_id == job_id
        jobs.stop_recording(job_id, {"ok": 1})

        # after adding new job and rotation, the total number of jobs should
        # not exceed 2
        assert jobs.job_ids.__len__() == 2
        # old job should no longer be there, after rotation
        filter = ["3"]
        res = jobs.dump(filter)
        assert len(res) == 0

        # last added job should be there, after rotation
        filter = ["1"]
        res = jobs.dump(filter)
        assert len(res) == 1