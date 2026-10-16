from staryan_edge_agent.cli import main


def test_cli_runs(capsys) -> None:
    main()
    assert "not implemented yet" in capsys.readouterr().out
