import yaml

def parse_config(raw):
    return yaml.load(raw, Loader=yaml.Loader)
