import json
import os
import sys
import pytest

code_root = os.path.realpath(__file__).replace("\\", "/").split("/tests/")[0]
test_root = code_root + "/tests/"
test_name = os.path.realpath(__file__)
test_dir = __file__.replace(".py", "")
sys.path.append(code_root)
sys.path.append(test_root)

from fwjobs import FwJobs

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
        jobs = FwJobs(jobs_db)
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
