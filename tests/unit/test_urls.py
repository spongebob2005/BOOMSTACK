import pytest

from boomstack.features.urls import data_url_code, is_data_url, url_path


@pytest.mark.parametrize(
    ("text", "path"),
    [
        ("./x.js", "./x.js"),
        ("./x.js?v=1#top", "./x.js"),
        ("./x.js#top?v=1", "./x.js"),
        ("./%78%2ejs", "./x.js"),
        ("./x%3f.js", "./x?.js"),
        ("./x\t.\r\njs", "./x.js"),
        ("\x01 ./x.js \x00", "./x.js"),
        (".\\lib\\x.js", "./lib/x.js"),
        ("./x\u00a0.js", "./x\u00a0.js"),
        ("./x%zz.js", "./x%zz.js"),
    ],
)
def test_a_path_is_read_as_node_reads_a_url(text, path):
    assert url_path(text) == path


@pytest.mark.parametrize(
    ("text", "code"),
    [
        ("data:text/javascript,run()", "run()"),
        ("DATA:text/javascript,run()", "run()"),
        ("da\nta:text/javascript,run()", "run()"),
        ("data:text/javascript;charset=utf-8,run(%221%22)#top", 'run("1")'),
        ("data:text/javascript;base64,cnVuKCk=", "run()"),
        ("data:text/javascript;base64,cnVuKCk", "run()"),
        ("data:text/javascript;base64,cnVu%4BCk%3D", "run()"),
        ("data:text/javascript;base64,cnVuKCI_Pz8-Pj4iKQ==", 'run("???>>>")'),
        ("data:application/json,{}", ""),
        ("data:application/wasm;base64,AGFzbQ==", None),
        ("data:text/javascript;base64,A", None),
        ("data:text/javascript", None),
    ],
)
def test_the_code_of_a_data_url(text, code):
    assert is_data_url(text)
    assert data_url_code(text) == code


def test_other_addresses_are_not_data_urls():
    assert not is_data_url("./data:x")
    assert not is_data_url("database")
