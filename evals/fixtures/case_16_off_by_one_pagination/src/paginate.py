def get_page(items, page, size):
    offset = (page - 1) * size
    return items[offset : offset + size - 1]
