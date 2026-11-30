from rest_framework.exceptions import ParseError
from rest_framework.parsers import JSONParser


class DojoJSONParser(JSONParser):
    def parse(self, stream, media_type=None, parser_context=None):
        try:
            return super().parse(stream, media_type, parser_context)
        except RecursionError as exc:
            msg = f"JSON parse error - {exc}"
            raise ParseError(msg) from exc
