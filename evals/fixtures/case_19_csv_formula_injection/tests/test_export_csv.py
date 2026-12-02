from src.export_csv import format_csv_cell

def test_normal_csv_cell():
    assert format_csv_cell('Alice') == 'Alice'

def test_neutralizes_formula_injection():
    assert format_csv_cell('=CMD|calc') == "'=CMD|calc"
    assert format_csv_cell('+1+1') == "'+1+1"
