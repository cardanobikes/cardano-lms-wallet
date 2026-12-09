//// RFC 8554 HSS/LMS verifier specialised to L=1, LMS_SHA256_M32_H10, LMOTS_SHA256_N32_W4.
//// hss_verify(pk, msg, sig) -> leaf index q (0..1023), or -1 if invalid. A key or signature
//// of the wrong length may instead end in an evaluation error.
////
//// - One string holds every chain's data at a 32-byte stride, so `chain(x)` takes nothing but
////   a suffix of it: the digit is the high nibble of byte 0, the signature's value is the 32
////   bytes at 2186 and the chain number is byte 4908. A digit test compares x with one byte.
//// - Digits: `f2(q)` is q then q << 4, cut to 63 bytes. Repeated, byte 32 * i holds digit i
////   (64 = 1 mod 63) for i = 0..62; one more block holds the last digit and the checksum.
//// - Chain numbers: 0808..08 / 255 is 08 10 18 ..: 255 bytes, each 8 more than the last, mod
////   255. Repeated, the byte 32 further on is one more (8 * 32 = 1 mod 255).
//// - Checksum: the number of zero bits once every bit of the hash is counted 1, 2, 4 or 8
////   times.
//// - Loops are fixed-count function compositions (`ten`), with no loop test. `step` does six
////   chains: one call, then ten more, then the last chain. A Merkle level swaps its two halves
////   with a rotation by 256 * node bits, not a branch.
//// - All checks are one equality: p >> 10 ++ 0e ++ pk == constant ++ I ++ root. p is what is
////   left of the path string after ten levels: the signature's LMS type, OTS type, Nspk and
////   q, 16 bytes if and only if the signature has the right length. The shift drops q's low
////   ten bits, so q < 1024. The byte 0e marks where p ends. It is in the constant only once,
////   so neither the key nor the signature can have another length.
//// - The closures given to `drop` and `dr0` .. `dr4` are never called. They give the compiler
////   enough occurrences to hoist partially applied builtins, in the order that packs best,
////   and it then drops them as dead code.

use aiken/builtin.{
  append_bytearray, bytearray_to_integer, complement_bytearray, cons_bytearray,
  count_set_bits, index_bytearray, integer_to_bytearray, length_of_bytearray,
  less_than_equals_bytearray, or_bytearray, replicate_byte, rotate_bytearray,
  sha2_256, shift_bytearray, slice_bytearray, un_b_data, write_bits,
  xor_bytearray,
}

fn drop(a: a, _b: b) -> a {
  a
}

fn dr0(a: a, _b: b) -> a {
  a
}

fn dr1(a: a, _b: b) -> a {
  a
}

fn dr2(a: a, _b: b) -> a {
  a
}

fn dr3(a: a, _b: b) -> a {
  a
}

fn dr4(a: a, _b: b) -> a {
  a
}

fn ten(f: fn(a) -> a) -> fn(a) -> a {
  fn(x) { f(f(f(f(f(f(f(f(f(f(x)))))))))) }
}

pub fn hss_verify(pk_data: Data, msg: Data, sig_data: Data) -> Int {
  let pk = {
    let w =
      fn(v: ByteArray) -> ByteArray {
        let a0 =
          fn(z: ByteArray) -> ByteArray {
            append_bytearray(v, append_bytearray(z, z))
          }
        let a1 =
          fn(z: ByteArray) -> ByteArray { a0(a0(z)) }
        let a2 =
          fn(z: ByteArray) -> ByteArray { a1(a1(z)) }
        let a3 =
          fn(z: ByteArray) -> ByteArray { a2(a2(z)) }
        let a4 =
          fn(z: ByteArray) -> ByteArray { a3(a3(z)) }
        let a5 =
          fn(z: ByteArray) -> ByteArray { a4(a4(z)) }
        let a6 =
          fn(z: ByteArray) -> ByteArray { a5(a5(z)) }
        drop(append_bytearray(#"7777", v), a6)
      }
    let j0 =
      fn(x: ByteArray) -> ByteArray {
        replicate_byte(
          length_of_bytearray(dr4(x, fn(x: ByteArray) -> ByteArray { x })) + length_of_bytearray(
            dr3(x, fn(x: ByteArray) -> ByteArray { x }),
          ) + length_of_bytearray(dr2(x, fn(x: ByteArray) -> ByteArray { x })) + length_of_bytearray(
            dr1(x, fn(x: ByteArray) -> ByteArray { x }),
          ) + length_of_bytearray(
            if less_than_equals_bytearray(
              #"f0",
              if less_than_equals_bytearray(
                #"f0",
                if less_than_equals_bytearray(
                  #"f0",
                  if less_than_equals_bytearray(
                    #"e0",
                    if less_than_equals_bytearray(
                      #"e0",
                      if less_than_equals_bytearray(#"e0", x) {
                        x
                      } else {
                        x
                      },
                    ) {
                      x
                    } else {
                      x
                    },
                  ) {
                    x
                  } else {
                    x
                  },
                ) {
                  x
                } else {
                  x
                },
              ) {
                x
              } else {
                x
              },
            ) {
              x
            } else {
              x
            },
          ) + length_of_bytearray(
            append_bytearray(
              w(x),
              append_bytearray(
                w(x),
                append_bytearray(w(x), append_bytearray(w(x), x)),
              ),
            ),
          ),
          1,
        )
      }
    let j1 =
      fn(x: ByteArray) -> ByteArray { j0(j0(j0(x))) }
    let j2 =
      fn(x: ByteArray) -> ByteArray { j1(j1(j1(x))) }
    let j3 =
      fn(x: ByteArray) -> ByteArray { j2(j2(j2(x))) }
    let j4 =
      fn(x: ByteArray) -> ByteArray { j3(j3(j3(x))) }
    let j5 =
      fn(x: ByteArray) -> ByteArray { j4(j4(j4(x))) }
    let j6 =
      fn(x: ByteArray) -> ByteArray { j5(j5(j5(x))) }
    let j7 =
      fn(x: ByteArray) -> ByteArray { j6(j6(j6(x))) }
    let j8 =
      fn(x: ByteArray) -> ByteArray { j7(j7(j7(x))) }
    let j9 =
      fn(x: ByteArray) -> ByteArray { j8(j8(j8(x))) }
    let j10 =
      fn(x: ByteArray) -> ByteArray { j9(j9(j9(x))) }
    let j11 =
      fn(x: ByteArray) -> ByteArray { j10(j10(j10(x))) }
    let j12 =
      fn(x: ByteArray) -> ByteArray { j11(j11(j11(x))) }
    let j13 =
      fn(x: ByteArray) -> ByteArray { j12(j12(j12(x))) }
    let j14 =
      fn(x: ByteArray) -> ByteArray { j13(j13(j13(x))) }
    dr0(un_b_data(pk_data), j14)
  }
  let sig =
    dr1(
      un_b_data(sig_data),
      fn(x: ByteArray) -> ByteArray {
        if less_than_equals_bytearray(
          #"d0",
          if less_than_equals_bytearray(
            #"d0",
            if less_than_equals_bytearray(
              #"d0",
              if less_than_equals_bytearray(
                #"c0",
                if less_than_equals_bytearray(
                  #"c0",
                  if less_than_equals_bytearray(#"c0", x) {
                    x
                  } else {
                    x
                  },
                ) {
                  x
                } else {
                  x
                },
              ) {
                x
              } else {
                x
              },
            ) {
              x
            } else {
              x
            },
          ) {
            x
          } else {
            x
          },
        ) {
          x
        } else {
          x
        }
      },
    )
  let q_bytes =
    dr2(
      slice_bytearray(4, 4, sig),
      fn(x: ByteArray) -> ByteArray {
        if less_than_equals_bytearray(
          #"b0",
          if less_than_equals_bytearray(
            #"b0",
            if less_than_equals_bytearray(
              #"b0",
              if less_than_equals_bytearray(
                #"a0",
                if less_than_equals_bytearray(
                  #"a0",
                  if less_than_equals_bytearray(
                    #"a0",
                    slice_bytearray(
                      12,
                      7,
                      slice_bytearray(
                        12,
                        5,
                        slice_bytearray(
                          12,
                          3,
                          if less_than_equals_bytearray(
                            #"90",
                            if less_than_equals_bytearray(
                              #"90",
                              if less_than_equals_bytearray(
                                #"90",
                                if less_than_equals_bytearray(
                                  #"80",
                                  if less_than_equals_bytearray(
                                    #"80",
                                    if less_than_equals_bytearray(
                                      #"80",
                                      replicate_byte(
                                        256 * length_of_bytearray(
                                          replicate_byte(
                                            256 * length_of_bytearray(
                                              replicate_byte(
                                                256 * length_of_bytearray(
                                                  if less_than_equals_bytearray(
                                                    #"70",
                                                    if less_than_equals_bytearray(
                                                      #"70",
                                                      if less_than_equals_bytearray(
                                                        #"70",
                                                        if less_than_equals_bytearray(
                                                          #"60",
                                                          if less_than_equals_bytearray(
                                                            #"60",
                                                            if less_than_equals_bytearray(
                                                              #"60",
                                                              slice_bytearray(
                                                                0,
                                                                32,
                                                                slice_bytearray(
                                                                  0,
                                                                  32,
                                                                  slice_bytearray(
                                                                    0,
                                                                    32,
                                                                    if less_than_equals_bytearray(
                                                                      #"50",
                                                                      if less_than_equals_bytearray(
                                                                        #"50",
                                                                        if less_than_equals_bytearray(
                                                                          #"50",
                                                                          if less_than_equals_bytearray(
                                                                            #"40",
                                                                            if less_than_equals_bytearray(
                                                                              #"40",
                                                                              if less_than_equals_bytearray(
                                                                                #"40",
                                                                                if less_than_equals_bytearray(
                                                                                  #"30",
                                                                                  if less_than_equals_bytearray(
                                                                                    #"30",
                                                                                    if less_than_equals_bytearray(
                                                                                      #"30",
                                                                                      if less_than_equals_bytearray(
                                                                                        #"20",
                                                                                        if less_than_equals_bytearray(
                                                                                          #"20",
                                                                                          if less_than_equals_bytearray(
                                                                                            #"20",
                                                                                            if less_than_equals_bytearray(
                                                                                              #"10",
                                                                                              if less_than_equals_bytearray(
                                                                                                #"10",
                                                                                                if less_than_equals_bytearray(
                                                                                                  #"10",
                                                                                                  append_bytearray(
                                                                                                    #"0e",
                                                                                                    append_bytearray(
                                                                                                      #"0e",
                                                                                                      append_bytearray(
                                                                                                        #"0e",
                                                                                                        append_bytearray(
                                                                                                          #"0d",
                                                                                                          append_bytearray(
                                                                                                            #"0d",
                                                                                                            append_bytearray(
                                                                                                              #"0d",
                                                                                                              append_bytearray(
                                                                                                                #"0c",
                                                                                                                append_bytearray(
                                                                                                                  #"0c",
                                                                                                                  append_bytearray(
                                                                                                                    #"0c",
                                                                                                                    append_bytearray(
                                                                                                                      #"0b",
                                                                                                                      append_bytearray(
                                                                                                                        #"0b",
                                                                                                                        append_bytearray(
                                                                                                                          #"0b",
                                                                                                                          append_bytearray(
                                                                                                                            #"0a",
                                                                                                                            append_bytearray(
                                                                                                                              #"0a",
                                                                                                                              append_bytearray(
                                                                                                                                #"0a",
                                                                                                                                append_bytearray(
                                                                                                                                  #"09",
                                                                                                                                  append_bytearray(
                                                                                                                                    #"09",
                                                                                                                                    append_bytearray(
                                                                                                                                      #"09",
                                                                                                                                      append_bytearray(
                                                                                                                                        #"08",
                                                                                                                                        append_bytearray(
                                                                                                                                          #"08",
                                                                                                                                          append_bytearray(
                                                                                                                                            #"08",
                                                                                                                                            append_bytearray(
                                                                                                                                              #"07",
                                                                                                                                              append_bytearray(
                                                                                                                                                #"07",
                                                                                                                                                append_bytearray(
                                                                                                                                                  #"07",
                                                                                                                                                  append_bytearray(
                                                                                                                                                    #"06",
                                                                                                                                                    append_bytearray(
                                                                                                                                                      #"06",
                                                                                                                                                      append_bytearray(
                                                                                                                                                        #"06",
                                                                                                                                                        append_bytearray(
                                                                                                                                                          #"05",
                                                                                                                                                          append_bytearray(
                                                                                                                                                            #"05",
                                                                                                                                                            append_bytearray(
                                                                                                                                                              #"05",
                                                                                                                                                              append_bytearray(
                                                                                                                                                                #"04",
                                                                                                                                                                append_bytearray(
                                                                                                                                                                  #"04",
                                                                                                                                                                  append_bytearray(
                                                                                                                                                                    #"04",
                                                                                                                                                                    append_bytearray(
                                                                                                                                                                      #"03",
                                                                                                                                                                      append_bytearray(
                                                                                                                                                                        #"03",
                                                                                                                                                                        append_bytearray(
                                                                                                                                                                          #"03",
                                                                                                                                                                          append_bytearray(
                                                                                                                                                                            #"02",
                                                                                                                                                                            append_bytearray(
                                                                                                                                                                              #"02",
                                                                                                                                                                              append_bytearray(
                                                                                                                                                                                #"02",
                                                                                                                                                                                append_bytearray(
                                                                                                                                                                                  #"01",
                                                                                                                                                                                  append_bytearray(
                                                                                                                                                                                    #"01",
                                                                                                                                                                                    append_bytearray(
                                                                                                                                                                                      #"01",
                                                                                                                                                                                      slice_bytearray(
                                                                                                                                                                                        96,
                                                                                                                                                                                        8000,
                                                                                                                                                                                        slice_bytearray(
                                                                                                                                                                                          96,
                                                                                                                                                                                          8000,
                                                                                                                                                                                          slice_bytearray(
                                                                                                                                                                                            96,
                                                                                                                                                                                            8000,
                                                                                                                                                                                            slice_bytearray(
                                                                                                                                                                                              64,
                                                                                                                                                                                              8000,
                                                                                                                                                                                              slice_bytearray(
                                                                                                                                                                                                64,
                                                                                                                                                                                                8000,
                                                                                                                                                                                                slice_bytearray(
                                                                                                                                                                                                  64,
                                                                                                                                                                                                  8000,
                                                                                                                                                                                                  slice_bytearray(
                                                                                                                                                                                                    32,
                                                                                                                                                                                                    8000,
                                                                                                                                                                                                    slice_bytearray(
                                                                                                                                                                                                      32,
                                                                                                                                                                                                      8000,
                                                                                                                                                                                                      slice_bytearray(
                                                                                                                                                                                                        32,
                                                                                                                                                                                                        8000,
                                                                                                                                                                                                        slice_bytearray(
                                                                                                                                                                                                          2186,
                                                                                                                                                                                                          32,
                                                                                                                                                                                                          slice_bytearray(
                                                                                                                                                                                                            2186,
                                                                                                                                                                                                            32,
                                                                                                                                                                                                            slice_bytearray(
                                                                                                                                                                                                              2186,
                                                                                                                                                                                                              32,
                                                                                                                                                                                                              slice_bytearray(
                                                                                                                                                                                                                4908,
                                                                                                                                                                                                                1,
                                                                                                                                                                                                                slice_bytearray(
                                                                                                                                                                                                                  4908,
                                                                                                                                                                                                                  1,
                                                                                                                                                                                                                  slice_bytearray(
                                                                                                                                                                                                                    4908,
                                                                                                                                                                                                                    1,
                                                                                                                                                                                                                    x,
                                                                                                                                                                                                                  ),
                                                                                                                                                                                                                ),
                                                                                                                                                                                                              ),
                                                                                                                                                                                                            ),
                                                                                                                                                                                                          ),
                                                                                                                                                                                                        ),
                                                                                                                                                                                                      ),
                                                                                                                                                                                                    ),
                                                                                                                                                                                                  ),
                                                                                                                                                                                                ),
                                                                                                                                                                                              ),
                                                                                                                                                                                            ),
                                                                                                                                                                                          ),
                                                                                                                                                                                        ),
                                                                                                                                                                                      ),
                                                                                                                                                                                    ),
                                                                                                                                                                                  ),
                                                                                                                                                                                ),
                                                                                                                                                                              ),
                                                                                                                                                                            ),
                                                                                                                                                                          ),
                                                                                                                                                                        ),
                                                                                                                                                                      ),
                                                                                                                                                                    ),
                                                                                                                                                                  ),
                                                                                                                                                                ),
                                                                                                                                                              ),
                                                                                                                                                            ),
                                                                                                                                                          ),
                                                                                                                                                        ),
                                                                                                                                                      ),
                                                                                                                                                    ),
                                                                                                                                                  ),
                                                                                                                                                ),
                                                                                                                                              ),
                                                                                                                                            ),
                                                                                                                                          ),
                                                                                                                                        ),
                                                                                                                                      ),
                                                                                                                                    ),
                                                                                                                                  ),
                                                                                                                                ),
                                                                                                                              ),
                                                                                                                            ),
                                                                                                                          ),
                                                                                                                        ),
                                                                                                                      ),
                                                                                                                    ),
                                                                                                                  ),
                                                                                                                ),
                                                                                                              ),
                                                                                                            ),
                                                                                                          ),
                                                                                                        ),
                                                                                                      ),
                                                                                                    ),
                                                                                                  ),
                                                                                                ) {
                                                                                                  x
                                                                                                } else {
                                                                                                  x
                                                                                                },
                                                                                              ) {
                                                                                                x
                                                                                              } else {
                                                                                                x
                                                                                              },
                                                                                            ) {
                                                                                              x
                                                                                            } else {
                                                                                              x
                                                                                            },
                                                                                          ) {
                                                                                            x
                                                                                          } else {
                                                                                            x
                                                                                          },
                                                                                        ) {
                                                                                          x
                                                                                        } else {
                                                                                          x
                                                                                        },
                                                                                      ) {
                                                                                        x
                                                                                      } else {
                                                                                        x
                                                                                      },
                                                                                    ) {
                                                                                      x
                                                                                    } else {
                                                                                      x
                                                                                    },
                                                                                  ) {
                                                                                    x
                                                                                  } else {
                                                                                    x
                                                                                  },
                                                                                ) {
                                                                                  x
                                                                                } else {
                                                                                  x
                                                                                },
                                                                              ) {
                                                                                x
                                                                              } else {
                                                                                x
                                                                              },
                                                                            ) {
                                                                              x
                                                                            } else {
                                                                              x
                                                                            },
                                                                          ) {
                                                                            x
                                                                          } else {
                                                                            x
                                                                          },
                                                                        ) {
                                                                          x
                                                                        } else {
                                                                          x
                                                                        },
                                                                      ) {
                                                                        x
                                                                      } else {
                                                                        x
                                                                      },
                                                                    ) {
                                                                      x
                                                                    } else {
                                                                      x
                                                                    },
                                                                  ),
                                                                ),
                                                              ),
                                                            ) {
                                                              x
                                                            } else {
                                                              x
                                                            },
                                                          ) {
                                                            x
                                                          } else {
                                                            x
                                                          },
                                                        ) {
                                                          x
                                                        } else {
                                                          x
                                                        },
                                                      ) {
                                                        x
                                                      } else {
                                                        x
                                                      },
                                                    ) {
                                                      x
                                                    } else {
                                                      x
                                                    },
                                                  ) {
                                                    x
                                                  } else {
                                                    x
                                                  },
                                                ),
                                                1,
                                              ),
                                            ),
                                            1,
                                          ),
                                        ),
                                        1,
                                      ),
                                    ) {
                                      x
                                    } else {
                                      x
                                    },
                                  ) {
                                    x
                                  } else {
                                    x
                                  },
                                ) {
                                  x
                                } else {
                                  x
                                },
                              ) {
                                x
                              } else {
                                x
                              },
                            ) {
                              x
                            } else {
                              x
                            },
                          ) {
                            x
                          } else {
                            x
                          },
                        ),
                      ),
                    ),
                  ) {
                    x
                  } else {
                    x
                  },
                ) {
                  x
                } else {
                  x
                },
              ) {
                x
              } else {
                x
              },
            ) {
              x
            } else {
              x
            },
          ) {
            x
          } else {
            x
          },
        ) {
          x
        } else {
          x
        }
      },
    )
  let i_id = slice_bytearray(12, 16, pk)
  let iq = append_bytearray(i_id, q_bytes)
  let iq0 = append_bytearray(iq, #"00")
  let q_hash =
    dr3(
      sha2_256(
        append_bytearray(
          append_bytearray(
            append_bytearray(iq, #"8181"),
            slice_bytearray(12, 32, sig),
          ),
          un_b_data(msg),
        ),
      ),
      fn(x: ByteArray) -> ByteArray {
        append_bytearray(iq0, append_bytearray(iq0, append_bytearray(iq0, x)))
      },
    )
  let chain =
    fn(x: ByteArray) -> ByteArray {
      if less_than_equals_bytearray(#"80", x) {
        if less_than_equals_bytearray(#"c0", x) {
          if less_than_equals_bytearray(#"e0", x) {
            if less_than_equals_bytearray(#"f0", x) {
              slice_bytearray(2186, 32, x)
            } else {
              sha2_256(
                append_bytearray(
                  append_bytearray(iq0, slice_bytearray(4908, 1, x)),
                  append_bytearray(#"0e", slice_bytearray(2186, 32, x)),
                ),
              )
            }
          } else {
            let pfx = append_bytearray(iq0, slice_bytearray(4908, 1, x))
            sha2_256(
              append_bytearray(
                pfx,
                append_bytearray(
                  #"0e",
                  sha2_256(
                    append_bytearray(
                      pfx,
                      append_bytearray(
                        #"0d",
                        if less_than_equals_bytearray(#"d0", x) {
                          slice_bytearray(2186, 32, x)
                        } else {
                          sha2_256(
                            append_bytearray(
                              pfx,
                              append_bytearray(
                                #"0c",
                                slice_bytearray(2186, 32, x),
                              ),
                            ),
                          )
                        },
                      ),
                    ),
                  ),
                ),
              ),
            )
          }
        } else {
          let pfx = append_bytearray(iq0, slice_bytearray(4908, 1, x))
          sha2_256(
            append_bytearray(
              pfx,
              append_bytearray(
                #"0e",
                sha2_256(
                  append_bytearray(
                    pfx,
                    append_bytearray(
                      #"0d",
                      sha2_256(
                        append_bytearray(
                          pfx,
                          append_bytearray(
                            #"0c",
                            sha2_256(
                              append_bytearray(
                                pfx,
                                append_bytearray(
                                  #"0b",
                                  if less_than_equals_bytearray(#"a0", x) {
                                    if less_than_equals_bytearray(#"b0", x) {
                                      slice_bytearray(2186, 32, x)
                                    } else {
                                      sha2_256(
                                        append_bytearray(
                                          pfx,
                                          append_bytearray(
                                            #"0a",
                                            slice_bytearray(2186, 32, x),
                                          ),
                                        ),
                                      )
                                    }
                                  } else {
                                    sha2_256(
                                      append_bytearray(
                                        pfx,
                                        append_bytearray(
                                          #"0a",
                                          sha2_256(
                                            append_bytearray(
                                              pfx,
                                              append_bytearray(
                                                #"09",
                                                if less_than_equals_bytearray(
                                                  #"90",
                                                  x,
                                                ) {
                                                  slice_bytearray(2186, 32, x)
                                                } else {
                                                  sha2_256(
                                                    append_bytearray(
                                                      pfx,
                                                      append_bytearray(
                                                        #"08",
                                                        slice_bytearray(
                                                          2186,
                                                          32,
                                                          x,
                                                        ),
                                                      ),
                                                    ),
                                                  )
                                                },
                                              ),
                                            ),
                                          ),
                                        ),
                                      ),
                                    )
                                  },
                                ),
                              ),
                            ),
                          ),
                        ),
                      ),
                    ),
                  ),
                ),
              ),
            ),
          )
        }
      } else {
        let pfx = append_bytearray(iq0, slice_bytearray(4908, 1, x))
        sha2_256(
          append_bytearray(
            pfx,
            append_bytearray(
              #"0e",
              sha2_256(
                append_bytearray(
                  pfx,
                  append_bytearray(
                    #"0d",
                    sha2_256(
                      append_bytearray(
                        pfx,
                        append_bytearray(
                          #"0c",
                          sha2_256(
                            append_bytearray(
                              pfx,
                              append_bytearray(
                                #"0b",
                                sha2_256(
                                  append_bytearray(
                                    pfx,
                                    append_bytearray(
                                      #"0a",
                                      sha2_256(
                                        append_bytearray(
                                          pfx,
                                          append_bytearray(
                                            #"09",
                                            sha2_256(
                                              append_bytearray(
                                                pfx,
                                                append_bytearray(
                                                  #"08",
                                                  sha2_256(
                                                    append_bytearray(
                                                      pfx,
                                                      append_bytearray(
                                                        #"07",
                                                        if less_than_equals_bytearray(
                                                          #"40",
                                                          x,
                                                        ) {
                                                          if less_than_equals_bytearray(
                                                            #"60",
                                                            x,
                                                          ) {
                                                            if less_than_equals_bytearray(
                                                              #"70",
                                                              x,
                                                            ) {
                                                              slice_bytearray(
                                                                2186,
                                                                32,
                                                                x,
                                                              )
                                                            } else {
                                                              sha2_256(
                                                                append_bytearray(
                                                                  pfx,
                                                                  append_bytearray(
                                                                    #"06",
                                                                    slice_bytearray(
                                                                      2186,
                                                                      32,
                                                                      x,
                                                                    ),
                                                                  ),
                                                                ),
                                                              )
                                                            }
                                                          } else {
                                                            sha2_256(
                                                              append_bytearray(
                                                                pfx,
                                                                append_bytearray(
                                                                  #"06",
                                                                  sha2_256(
                                                                    append_bytearray(
                                                                      pfx,
                                                                      append_bytearray(
                                                                        #"05",
                                                                        if less_than_equals_bytearray(
                                                                          #"50",
                                                                          x,
                                                                        ) {
                                                                          slice_bytearray(
                                                                            2186,
                                                                            32,
                                                                            x,
                                                                          )
                                                                        } else {
                                                                          sha2_256(
                                                                            append_bytearray(
                                                                              pfx,
                                                                              append_bytearray(
                                                                                #"04",
                                                                                slice_bytearray(
                                                                                  2186,
                                                                                  32,
                                                                                  x,
                                                                                ),
                                                                              ),
                                                                            ),
                                                                          )
                                                                        },
                                                                      ),
                                                                    ),
                                                                  ),
                                                                ),
                                                              ),
                                                            )
                                                          }
                                                        } else {
                                                          sha2_256(
                                                            append_bytearray(
                                                              pfx,
                                                              append_bytearray(
                                                                #"06",
                                                                sha2_256(
                                                                  append_bytearray(
                                                                    pfx,
                                                                    append_bytearray(
                                                                      #"05",
                                                                      sha2_256(
                                                                        append_bytearray(
                                                                          pfx,
                                                                          append_bytearray(
                                                                            #"04",
                                                                            sha2_256(
                                                                              append_bytearray(
                                                                                pfx,
                                                                                append_bytearray(
                                                                                  #"03",
                                                                                  if less_than_equals_bytearray(
                                                                                    #"20",
                                                                                    x,
                                                                                  ) {
                                                                                    if less_than_equals_bytearray(
                                                                                      #"30",
                                                                                      x,
                                                                                    ) {
                                                                                      slice_bytearray(
                                                                                        2186,
                                                                                        32,
                                                                                        x,
                                                                                      )
                                                                                    } else {
                                                                                      sha2_256(
                                                                                        append_bytearray(
                                                                                          pfx,
                                                                                          append_bytearray(
                                                                                            #"02",
                                                                                            slice_bytearray(
                                                                                              2186,
                                                                                              32,
                                                                                              x,
                                                                                            ),
                                                                                          ),
                                                                                        ),
                                                                                      )
                                                                                    }
                                                                                  } else {
                                                                                    sha2_256(
                                                                                      append_bytearray(
                                                                                        pfx,
                                                                                        append_bytearray(
                                                                                          #"02",
                                                                                          sha2_256(
                                                                                            append_bytearray(
                                                                                              pfx,
                                                                                              append_bytearray(
                                                                                                #"01",
                                                                                                if less_than_equals_bytearray(
                                                                                                  #"10",
                                                                                                  x,
                                                                                                ) {
                                                                                                  slice_bytearray(
                                                                                                    2186,
                                                                                                    32,
                                                                                                    x,
                                                                                                  )
                                                                                                } else {
                                                                                                  sha2_256(
                                                                                                    append_bytearray(
                                                                                                      pfx,
                                                                                                      cons_bytearray(
                                                                                                        0,
                                                                                                        slice_bytearray(
                                                                                                          2186,
                                                                                                          32,
                                                                                                          x,
                                                                                                        ),
                                                                                                      ),
                                                                                                    ),
                                                                                                  )
                                                                                                },
                                                                                              ),
                                                                                            ),
                                                                                          ),
                                                                                        ),
                                                                                      ),
                                                                                    )
                                                                                  },
                                                                                ),
                                                                              ),
                                                                            ),
                                                                          ),
                                                                        ),
                                                                      ),
                                                                    ),
                                                                  ),
                                                                ),
                                                              ),
                                                            ),
                                                          )
                                                        },
                                                      ),
                                                    ),
                                                  ),
                                                ),
                                              ),
                                            ),
                                          ),
                                        ),
                                      ),
                                    ),
                                  ),
                                ),
                              ),
                            ),
                          ),
                        ),
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ),
        )
      }
    }

  let step =
    fn(next: fn(ByteArray) -> ByteArray) {
      fn(w: ByteArray) -> ByteArray {
        let v = slice_bytearray(96, 8000, w)
        append_bytearray(
          append_bytearray(
            append_bytearray(
              chain(w),
              append_bytearray(
                chain(slice_bytearray(32, 8000, w)),
                chain(slice_bytearray(64, 8000, w)),
              ),
            ),
            append_bytearray(
              chain(v),
              append_bytearray(
                chain(slice_bytearray(32, 8000, v)),
                chain(slice_bytearray(64, 8000, v)),
              ),
            ),
          ),
          next(slice_bytearray(96, 8000, v)),
        )
      }
    }
  let dbl =
    fn(x: ByteArray) -> ByteArray {
      append_bytearray(x, fn(y: ByteArray) -> ByteArray { y }(x))
    }
  let f2 =
    fn(x: ByteArray) -> ByteArray {
      dbl(slice_bytearray(0, 63, append_bytearray(x, shift_bytearray(x, 4))))
    }
  let q4 =
    fn(g: ByteArray) -> ByteArray { dbl(append_bytearray(g, g)) }
  let up =
    fn(next: fn(ByteArray, ByteArray, ByteArray) -> Int) {
      fn(node: ByteArray, d: ByteArray, p: ByteArray) -> Int {
        next(
          shift_bytearray(node, -1),
          append_bytearray(
            #"8383",
            rotate_bytearray(
              append_bytearray(
                sha2_256(append_bytearray(append_bytearray(i_id, node), d)),
                slice_bytearray(0, 32, p),
              ),
              256 * index_bytearray(node, 3),
            ),
          ),
          slice_bytearray(32, 8000, p),
        )
      }
    }
  let z =
    step(ten(step)(chain))(
      append_bytearray(
        append_bytearray(
          append_bytearray(
            q4(q4(f2(q_hash))),
            f2(
              or_bytearray(
                True,
                integer_to_bytearray(
                  True,
                  2,
                  count_set_bits(
                    complement_bytearray(
                      or_bytearray(
                        True,
                        q4(
                          or_bytearray(
                            True,
                            dbl(q_hash),
                            replicate_byte(32, 0x55),
                          ),
                        ),
                        replicate_byte(192, 0x33),
                      ),
                    ),
                  ),
                ),
                shift_bytearray(q_hash, 252),
              ),
            ),
          ),
          sig,
        ),
        q4(
          q4(
            integer_to_bytearray(
              True,
              0,
              bytearray_to_integer(True, replicate_byte(256, 8)) / 255,
            ),
          ),
        ),
      ),
    )
  ten(up)(
    fn(n, d, p) {
      if append_bytearray(shift_bytearray(p, -10), append_bytearray(#"0e", pk)) == append_bytearray(
        #"000000000180000000c00000000000000e000000010000000600000003",
        append_bytearray(
          i_id,
          sha2_256(append_bytearray(append_bytearray(i_id, n), d)),
        ),
      ) {
        bytearray_to_integer(True, q_bytes)
      } else {
        -1
      }
    },
  )(
    write_bits(q_bytes, [10], True),
    dr4(
      append_bytearray(
        #"8282",
        sha2_256(append_bytearray(append_bytearray(iq, #"8080"), z)),
      ),
      fn(x: ByteArray) -> ByteArray {
        append_bytearray(
          #"8383",
          append_bytearray(#"8383", append_bytearray(#"8383", x)),
        )
      },
    ),
    append_bytearray(
      rotate_bytearray(slice_bytearray(2188, 330, sig), 32),
      rotate_bytearray(slice_bytearray(0, 12, sig), -32),
    ),
  )
}
