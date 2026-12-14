; BinForge View - Syntax Highlighting

; Header box (title)
(box_middle) @title

; Section headers
(section_header) @heading

; Key-value pairs
(key_value
  key: (key) @label
  value: (value) @string)

; Key in key-value
(key) @property

; Value in key-value
(value) @string

; Box table elements
(table_top) @punctuation.delimiter
(table_row) @punctuation.delimiter
(table_bottom) @punctuation.delimiter

; Error and warning lines
(error_line) @error
(locked_line) @warning

; Special values
(value) @constant.builtin
  (#match? @constant.builtin "^<ENCRYPTED")
(value) @constant.builtin
  (#match? @constant.builtin "^\\(")

; Numbers in values
(value) @number
  (#match? @number "\\b\\d+\\b")

; Hex addresses
(value) @number.hex
  (#match? @number.hex "0x[0-9A-Fa-f]+")

; Boolean-like
(value) @boolean
  (#match? @boolean "\\b(YES|no|TRUE|FALSE)\\b")