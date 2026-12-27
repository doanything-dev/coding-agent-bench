def matches(selection, event):
    return all(event.get(field) == value for field, value in selection.items())
