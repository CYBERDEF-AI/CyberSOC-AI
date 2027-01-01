import json
from unittest.mock import Mock

from cybersoc.api import deployment


def test_prepares_graph_once_and_resumes_an_unfinished_import(tmp_path, monkeypatch):
    folder = tmp_path / deployment.GRAPH
    folder.parent.mkdir(parents=True)
    corpus = Mock()
    selection = Mock()
    monkeypatch.setattr(deployment, "load_corpus", corpus)
    monkeypatch.setattr(deployment, "build_selection", selection)

    def write_selection(manifest, path):
        path.parent.mkdir()
        path.write_text("selection", encoding="utf-8")

    def project(corpus, manifest, out):
        (out / "build.json").write_text(json.dumps({"nodes": 3}), encoding="utf-8")

    monkeypatch.setattr(deployment, "write_selection", write_selection)
    monkeypatch.setattr(deployment, "project", project)
    driver = Mock()
    driver.execute_query.side_effect = [Mock(records=[(0,)]), Mock(records=[(1,)])]
    conn = Mock()
    conn.__enter__ = Mock(return_value=driver)
    conn.__exit__ = Mock(return_value=False)
    monkeypatch.setattr(deployment, "connect", Mock(return_value=conn))
    load = Mock()
    check = Mock()
    monkeypatch.setattr(deployment, "load", load)
    monkeypatch.setattr(deployment, "check_loaded", check)

    deployment.prepare_graph(tmp_path)
    deployment.prepare_graph(tmp_path)

    corpus.assert_called_once_with(tmp_path)
    selection.assert_called_once_with(corpus.return_value)
    assert (folder / "selection.json").is_file()
    load.assert_called_once_with(driver, folder, reset=False)
    assert check.call_count == 2
    check.assert_called_with(driver, {"nodes": 3})
