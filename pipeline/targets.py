"""Target registry: where each library comes from, how its sources are compiled into a harness,
and the reference harnesses that the harness stage can pick from.

Templates in argv lists:
  {src}  prepared copy of the library sources        {h}    harnesses/<target>/
  {base} base seed directory of the target           {out}  seed output directory of one harness
  {tmp}  scratch directory of one harness

Each harness lists `covers`: library files and functions it drives. The harness stage scores a harness
by the LLM's fuzz targets that fall in those files or functions and fuzzes the best ones first.
"""

TARGETS = {
    "mxml": {
        "url": "https://github.com/michaelrsweet/mxml",
        "ref": "v4.0.6",
        "prepare": [["./configure", "--disable-shared", "--quiet"]],
        "includes": ["{src}"],
        "sources": ["mxml-*.c"],
        "exclude": [],
        "libs": ["-lpthread"],
        "base_seeds": ["python3", "{h}/base_seeds.py", "{src}", "{base}"],
        "dict": "xml.dict",
        "harnesses": [
            {"name": "mxml", "file": "fuzz_mxml.c", "seeds": "base",
             "covers": ["mxml-file.c", "mxml-index.c", "mxml-search.c", "mxml-get.c", "mxml-node.c",
                        "mxmlLoadString", "mxmlSaveString", "mxmlIndexNew", "mxmlFindElement"]},
            {"name": "sax_keep", "file": "fuzz_sax_keep.c", "seeds": "base",
             "covers": ["mxml-file.c", "mxml-node.c", "mxml_load_data", "mxmlLoadString", "mxmlRetain",
                        "mxmlRelease", "mxml_parse_element", "mxml_getc"]},
            {"name": "findpath", "file": "fuzz_findpath.c", "seeds": "base",
             "covers": ["mxml-search.c", "mxml-index.c", "mxml-file.c", "mxmlFindPath", "mxmlIndexFind",
                        "mxmlIndexNew", "mxmlFindElement"]},
            {"name": "io", "file": "fuzz_io.c",
             "seeds": ["python3", "{h}/gen_io_seeds.py", "{base}/*", "{out}"],
             "covers": ["mxml-file.c", "mxml-options.c", "mxml-private.c", "mxmlLoadFd", "mxmlLoadFile",
                        "mxmlLoadIO", "mxmlSaveFd", "mxmlSaveString", "mxml_read_cb_fd", "mxml_write_node",
                        "mxml_get_entity"]},
            {"name": "mut", "file": "fuzz_mut.c",
             "seeds": ["python3", "{h}/gen_mut_seeds.py", "{base}/*", "{out}"],
             "covers": ["mxml-node.c", "mxml-set.c", "mxml-attr.c", "mxml-index.c", "mxmlAdd", "mxmlRemove",
                        "mxmlDelete", "mxmlElementSetAttr", "mxmlSetText", "mxml_set_attr"]},
        ],
    },
    "tinycbor": {
        "url": "https://github.com/intel/tinycbor",
        "ref": "v7.1",
        "prepare": [["cmake", "-S", ".", "-B", "_cfg", "-DCMAKE_BUILD_TYPE=Debug"]],
        "includes": ["{src}/src", "{src}/_cfg", "{src}/_cfg/src"],
        "sources": ["src/*.c"],
        "exclude": ["src/open_memstream.c"],
        "libs": [],
        "base_seeds": ["python3", "{h}/base_seeds.py", "{src}", "{base}"],
        "dict": "cbor.dict",
        "harnesses": [
            {"name": "cbor", "file": "fuzz_cbor.c", "seeds": "base",
             "covers": ["cborparser.c", "cborpretty.c", "cbortojson.c", "cborvalidation.c",
                        "cbor_value_to_json_advance", "cbor_value_to_pretty_advance", "cbor_value_validate"]},
            {"name": "cbor_reader", "file": "fuzz_cbor_reader.c", "seeds": "base",
             "covers": ["cborparser.c", "cbortojson.c", "cbor_parser_init_reader", "cbor_value_to_json_advance",
                        "text_string_to_escaped", "map_to_json", "array_to_json"]},
            {"name": "reader_api", "file": "fuzz_cbor_reader_api.c",
             "seeds": ["python3", "{h}/gen_reader_seeds.py", "{out}"],
             "covers": ["cborparser.c", "cbortojson.c", "cborparser_dup_string.c", "cborvalidation.c",
                        "cborpretty.c", "cbor_parser_init_reader", "cbor_value_to_json_advance",
                        "text_string_to_escaped", "generic_dump_base64", "dump_bytestring_base16",
                        "iterate_string_chunks", "cbor_value_copy_text_string", "cbor_value_validate"]},
            {"name": "reader_api_ndebug", "file": "fuzz_cbor_reader_api.c", "cflags": ["-DNDEBUG"],
             "seeds": ["python3", "{h}/gen_reader_seeds.py", "{out}"],
             "covers": ["cbortojson.c", "text_string_to_escaped", "generic_dump_base64",
                        "dump_bytestring_base16", "cbor_value_to_json_advance"]},
            {"name": "h1_parser", "file": "h1_parser.c",
             "seeds": ["python3", "{h}/gen_api_seeds.py", "{tmp}", "{base}"], "seeds_dir": "{tmp}/seeds_h1",
             "covers": ["cborparser.c", "cborparser_dup_string.c", "cborparser_float.c", "cborvalidation.c",
                        "cbor_value_map_find_value", "cbor_value_copy_byte_string", "iterate_string_chunks",
                        "cbor_value_calculate_string_length", "cbor_value_advance"]},
            {"name": "h2_text", "file": "h2_text.c",
             "seeds": ["python3", "{h}/gen_api_seeds.py", "{tmp}", "{base}"], "seeds_dir": "{tmp}/seeds_h2",
             "covers": ["cborpretty.c", "cbortojson.c", "cborvalidation.c", "cbor_value_to_pretty_stream",
                        "cbor_value_to_json_advance", "value_to_pretty"]},
            {"name": "h3_encoder", "file": "h3_encoder.c",
             "seeds": ["python3", "{h}/gen_api_seeds.py", "{tmp}", "{base}"], "seeds_dir": "{tmp}/seeds_h3",
             "covers": ["cborencoder.c", "cborencoder_close_container_checked.c", "cborencoder_float.c",
                        "cbor_encode_simple_value", "encode_number", "encode_string", "append_to_buffer"]},
            {"name": "h4_enc_big", "file": "h4_enc_big.c",
             "seeds": ["python3", "{h}/gen_h4_seeds.py", "{out}"],
             "covers": ["cborencoder.c", "append_to_buffer", "encode_string", "cbor_encode_byte_string",
                        "cbor_encode_text_string"]},
        ],
    },
    "quirc": {
        "url": "https://github.com/dlbeer/quirc",
        "ref": "f2e4271",
        "prepare": [],
        "includes": ["{src}/lib"],
        "sources": ["lib/*.c"],
        "exclude": [],
        "libs": ["-lm"],
        "base_seeds": ["python3", "{h}/base_seeds.py", "{src}", "{base}", "decode"],
        "dict": None,
        "harnesses": [
            {"name": "quirc_decode", "file": "fuzz_quirc_decode.c", "seeds": "base",
             "covers": ["decode.c", "version_db.c", "quirc_decode", "correct_block", "codestream_ecc",
                        "decode_payload", "read_data"]},
            {"name": "quirc_image", "file": "fuzz_quirc_image.c",
             "seeds": ["python3", "{h}/base_seeds.py", "{src}", "{out}", "image"],
             "covers": ["identify.c", "quirc.c", "decode.c", "quirc_end", "quirc_extract", "flood_fill_seed",
                        "finder_scan", "perspective_map", "quirc_decode"]},
            {"name": "bigsparse", "file": "fuzz_bigsparse.c", "cflags": ["-I{h}/h"],
             "seeds": ["python3", "{h}/mk_img_seeds.py", "{out}", "{tmp}/life"],
             "covers": ["identify.c", "quirc.c", "quirc_end", "quirc_extract", "flood_fill_seed", "pixels_setup"]},
            {"name": "lifecycle", "file": "fuzz_lifecycle.c", "cflags": ["-I{h}/h"],
             "seeds": ["python3", "{h}/mk_img_seeds.py", "{tmp}/big", "{out}"],
             "covers": ["quirc.c", "identify.c", "quirc_resize", "quirc_begin", "quirc_end", "quirc_extract",
                        "quirc_flip"]},
            {"name": "struct_decode", "file": "fuzz_struct_decode.c", "cflags": ["-I{h}/h"],
             "seeds": ["python3", "{h}/mk_struct_seeds.py", "{out}"],
             "covers": ["decode.c", "version_db.c", "quirc_decode", "quirc_flip", "correct_block",
                        "correct_format", "decode_payload", "read_format"]},
        ],
    },
}


def lookup(url_or_name):
    """Registry entry for a target given its name or git URL (None when unknown)."""
    key = url_or_name.rstrip("/").removesuffix(".git").rsplit("/", 1)[-1].lower()
    return key, TARGETS.get(key)
