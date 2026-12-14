module.exports = grammar({
  name: 'binforge_view',

  extras: $ => [/\s/],

  rules: {
    source_file: $ => repeat($._line),

    _line: $ => choice(
      $.header_box,
      $.section_header,
      $.key_value,
      $.box_table,
      $.error_line,
      $.locked_line,
      $.empty_line,
      /.*/
    ),

    // Box-drawn header: ╭────╮ / │ Title │ / ╰────╯
    header_box: $ => seq(
      $.box_top,
      $.box_middle,
      $.box_bottom
    ),

    box_top: $ => /╭[─┬╮╴]*/,
    box_middle: $ => /│[^│]*│/,
    box_bottom: $ => /╰[─┴╯╶]*/,

    // Section headers: [ HEADER ], [ DATA (KEY-VALUE) ], [ RECORDS TABLE ]
    section_header: $ => seq(
      '[',
      choice('HEADER', 'DATA (KEY-VALUE)', 'RECORDS TABLE', 'SCHEMAS'),
      ']'
    ),

    // Key = Value pairs
    key_value: $ => seq(
      $.key,
      ' = ',
      $.value
    ),

    key: $ => /[^\s=]+/,
    value: $ => /.*/,

    // Box-drawn tables
    box_table: $ => seq(
      $.table_top,
      repeat($.table_row),
      $.table_bottom
    ),

    table_top: $ => /╭[─┬╮╴]*/,
    table_row: $ => /│[^│]*│/,
    table_bottom: $ => /╰[─┴╯╶]*/,

    // Error and locked lines
    error_line: $ => /! ERROR: .*/,
    locked_line: $ => /! LOCKED: .*/,

    empty_line: $ => /^\s*$/,
  }
});