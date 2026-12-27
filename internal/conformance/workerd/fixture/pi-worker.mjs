// workers/pi-runtime/src/errors.ts
var PiRuntimeError = class extends Error {
  code;
  constructor(code, message, options) {
    super(message, options);
    this.name = "PiRuntimeError";
    this.code = code;
  }
};
var BoundaryFault = class extends Error {
  code;
  constructor(code, message, options) {
    super(message, options);
    this.name = "BoundaryFault";
    this.code = code;
  }
};

// workers/pi-runtime/src/authority.ts
var MAX_AUTHORITY_BYTES = 4096;
var OpaqueTurnAuthority = class {
  #token;
  constructor(token) {
    if (!(token instanceof Uint8Array) || Object.getPrototypeOf(token) !== Uint8Array.prototype || token.byteLength === 0 || token.byteLength > MAX_AUTHORITY_BYTES) {
      throw new PiRuntimeError(
        "INVALID_CONTEXT",
        `turn authority must contain 1..${MAX_AUTHORITY_BYTES} opaque bytes`
      );
    }
    this.#token = new Uint8Array(token);
    Object.freeze(this);
  }
  toString() {
    return "[OpaqueTurnAuthority REDACTED]";
  }
  toJSON() {
    return "[OpaqueTurnAuthority REDACTED]";
  }
  isPresent() {
    return this.#token.byteLength > 0;
  }
};
function createOpaqueTurnAuthority(token) {
  return new OpaqueTurnAuthority(token);
}

// packages/protocol-types/src/errors.ts
var ProtocolValidationError = class extends Error {
  path;
  constructor(path, message) {
    super(`${path}: ${message}`);
    this.name = "ProtocolValidationError";
    this.path = path;
  }
};
function validationError(path, message) {
  throw new ProtocolValidationError(path, message);
}

// packages/protocol-types/src/unicode15-stream-safe-table.ts
var UNICODE_15_NON_STARTER_RANGES = Object.freeze([
  168,
  168,
  1,
  175,
  175,
  1,
  180,
  180,
  1,
  184,
  184,
  1,
  192,
  197,
  1,
  199,
  207,
  1,
  209,
  214,
  1,
  217,
  221,
  1,
  224,
  229,
  1,
  231,
  239,
  1,
  241,
  246,
  1,
  249,
  253,
  1,
  255,
  271,
  1,
  274,
  293,
  1,
  296,
  304,
  1,
  308,
  311,
  1,
  313,
  318,
  1,
  323,
  328,
  1,
  332,
  337,
  1,
  340,
  357,
  1,
  360,
  382,
  1,
  416,
  417,
  1,
  431,
  432,
  1,
  452,
  454,
  1,
  461,
  468,
  1,
  469,
  476,
  2,
  478,
  481,
  2,
  482,
  483,
  1,
  486,
  491,
  1,
  492,
  493,
  2,
  494,
  496,
  1,
  500,
  501,
  1,
  504,
  505,
  1,
  506,
  507,
  2,
  508,
  539,
  1,
  542,
  543,
  1,
  550,
  553,
  1,
  554,
  557,
  2,
  558,
  559,
  1,
  560,
  561,
  2,
  562,
  563,
  1,
  728,
  733,
  1,
  768,
  835,
  5,
  836,
  836,
  10,
  837,
  846,
  5,
  848,
  879,
  5,
  890,
  890,
  1,
  900,
  900,
  1,
  901,
  901,
  2,
  902,
  902,
  1,
  904,
  906,
  1,
  908,
  908,
  1,
  910,
  911,
  1,
  912,
  912,
  2,
  938,
  943,
  1,
  944,
  944,
  2,
  970,
  974,
  1,
  979,
  980,
  1,
  1024,
  1025,
  1,
  1027,
  1027,
  1,
  1031,
  1031,
  1,
  1036,
  1038,
  1,
  1049,
  1049,
  1,
  1081,
  1081,
  1,
  1104,
  1105,
  1,
  1107,
  1107,
  1,
  1111,
  1111,
  1,
  1116,
  1118,
  1,
  1142,
  1143,
  1,
  1155,
  1159,
  5,
  1217,
  1218,
  1,
  1232,
  1235,
  1,
  1238,
  1239,
  1,
  1242,
  1247,
  1,
  1250,
  1255,
  1,
  1258,
  1269,
  1,
  1272,
  1273,
  1,
  1425,
  1469,
  5,
  1471,
  1471,
  5,
  1473,
  1474,
  5,
  1476,
  1477,
  5,
  1479,
  1479,
  5,
  1552,
  1562,
  5,
  1570,
  1574,
  1,
  1611,
  1631,
  5,
  1648,
  1648,
  5,
  1728,
  1728,
  1,
  1730,
  1730,
  1,
  1747,
  1747,
  1,
  1750,
  1756,
  5,
  1759,
  1764,
  5,
  1767,
  1768,
  5,
  1770,
  1773,
  5,
  1809,
  1809,
  5,
  1840,
  1866,
  5,
  2027,
  2035,
  5,
  2045,
  2045,
  5,
  2070,
  2073,
  5,
  2075,
  2083,
  5,
  2085,
  2087,
  5,
  2089,
  2093,
  5,
  2137,
  2139,
  5,
  2200,
  2207,
  5,
  2250,
  2273,
  5,
  2275,
  2303,
  5,
  2345,
  2345,
  1,
  2353,
  2353,
  1,
  2356,
  2356,
  1,
  2364,
  2364,
  5,
  2381,
  2381,
  5,
  2385,
  2388,
  5,
  2392,
  2399,
  1,
  2492,
  2492,
  5,
  2494,
  2494,
  5,
  2507,
  2508,
  1,
  2509,
  2509,
  5,
  2519,
  2519,
  5,
  2524,
  2525,
  1,
  2527,
  2527,
  1,
  2558,
  2558,
  5,
  2611,
  2611,
  1,
  2614,
  2614,
  1,
  2620,
  2620,
  5,
  2637,
  2637,
  5,
  2649,
  2651,
  1,
  2654,
  2654,
  1,
  2748,
  2748,
  5,
  2765,
  2765,
  5,
  2876,
  2876,
  5,
  2878,
  2878,
  5,
  2888,
  2888,
  1,
  2891,
  2892,
  1,
  2893,
  2893,
  5,
  2902,
  2903,
  5,
  2908,
  2909,
  1,
  2964,
  2964,
  1,
  3006,
  3006,
  5,
  3018,
  3020,
  1,
  3021,
  3021,
  5,
  3031,
  3031,
  5,
  3132,
  3132,
  5,
  3144,
  3144,
  1,
  3149,
  3149,
  5,
  3157,
  3158,
  5,
  3260,
  3260,
  5,
  3264,
  3264,
  1,
  3266,
  3266,
  5,
  3271,
  3272,
  1,
  3274,
  3274,
  1,
  3275,
  3275,
  2,
  3277,
  3277,
  5,
  3285,
  3286,
  5,
  3387,
  3388,
  5,
  3390,
  3390,
  5,
  3402,
  3404,
  1,
  3405,
  3405,
  5,
  3415,
  3415,
  5,
  3530,
  3530,
  5,
  3535,
  3535,
  5,
  3546,
  3546,
  1,
  3548,
  3548,
  1,
  3549,
  3549,
  2,
  3550,
  3550,
  1,
  3551,
  3551,
  5,
  3640,
  3642,
  5,
  3656,
  3659,
  5,
  3768,
  3770,
  5,
  3784,
  3787,
  5,
  3864,
  3865,
  5,
  3893,
  3893,
  5,
  3895,
  3895,
  5,
  3897,
  3897,
  5,
  3953,
  3954,
  5,
  3955,
  3955,
  10,
  3956,
  3956,
  5,
  3957,
  3957,
  10,
  3958,
  3958,
  1,
  3959,
  3959,
  2,
  3960,
  3960,
  1,
  3961,
  3961,
  2,
  3962,
  3965,
  5,
  3968,
  3968,
  5,
  3969,
  3969,
  10,
  3970,
  3972,
  5,
  3974,
  3975,
  5,
  4038,
  4038,
  5,
  4134,
  4134,
  1,
  4142,
  4142,
  5,
  4151,
  4151,
  5,
  4153,
  4154,
  5,
  4237,
  4237,
  5,
  4449,
  4469,
  5,
  4520,
  4546,
  5,
  4957,
  4959,
  5,
  5908,
  5909,
  5,
  5940,
  5940,
  5,
  6098,
  6098,
  5,
  6109,
  6109,
  5,
  6313,
  6313,
  5,
  6457,
  6459,
  5,
  6679,
  6680,
  5,
  6752,
  6752,
  5,
  6773,
  6780,
  5,
  6783,
  6783,
  5,
  6832,
  6845,
  5,
  6847,
  6862,
  5,
  6918,
  6918,
  1,
  6920,
  6920,
  1,
  6922,
  6922,
  1,
  6924,
  6924,
  1,
  6926,
  6926,
  1,
  6930,
  6930,
  1,
  6964,
  6965,
  5,
  6971,
  6971,
  1,
  6973,
  6973,
  1,
  6976,
  6977,
  1,
  6979,
  6979,
  1,
  6980,
  6980,
  5,
  7019,
  7027,
  5,
  7082,
  7083,
  5,
  7142,
  7142,
  5,
  7154,
  7155,
  5,
  7223,
  7223,
  5,
  7376,
  7378,
  5,
  7380,
  7392,
  5,
  7394,
  7400,
  5,
  7405,
  7405,
  5,
  7412,
  7412,
  5,
  7416,
  7417,
  5,
  7616,
  7679,
  5,
  7680,
  7687,
  1,
  7688,
  7689,
  2,
  7690,
  7699,
  1,
  7700,
  7703,
  2,
  7704,
  7707,
  1,
  7708,
  7709,
  2,
  7710,
  7725,
  1,
  7726,
  7727,
  2,
  7728,
  7735,
  1,
  7736,
  7737,
  2,
  7738,
  7755,
  1,
  7756,
  7763,
  2,
  7764,
  7771,
  1,
  7772,
  7773,
  2,
  7774,
  7779,
  1,
  7780,
  7785,
  2,
  7786,
  7799,
  1,
  7800,
  7803,
  2,
  7804,
  7833,
  1,
  7835,
  7835,
  1,
  7840,
  7843,
  1,
  7844,
  7863,
  2,
  7864,
  7869,
  1,
  7870,
  7879,
  2,
  7880,
  7887,
  1,
  7888,
  7907,
  2,
  7908,
  7911,
  1,
  7912,
  7921,
  2,
  7922,
  7929,
  1,
  7936,
  7937,
  1,
  7938,
  7943,
  2,
  7944,
  7945,
  1,
  7946,
  7951,
  2,
  7952,
  7953,
  1,
  7954,
  7957,
  2,
  7960,
  7961,
  1,
  7962,
  7965,
  2,
  7968,
  7969,
  1,
  7970,
  7975,
  2,
  7976,
  7977,
  1,
  7978,
  7983,
  2,
  7984,
  7985,
  1,
  7986,
  7991,
  2,
  7992,
  7993,
  1,
  7994,
  7999,
  2,
  8e3,
  8001,
  1,
  8002,
  8005,
  2,
  8008,
  8009,
  1,
  8010,
  8013,
  2,
  8016,
  8017,
  1,
  8018,
  8023,
  2,
  8025,
  8025,
  1,
  8027,
  8027,
  2,
  8029,
  8029,
  2,
  8031,
  8031,
  2,
  8032,
  8033,
  1,
  8034,
  8039,
  2,
  8040,
  8041,
  1,
  8042,
  8047,
  2,
  8048,
  8061,
  1,
  8064,
  8065,
  2,
  8066,
  8071,
  3,
  8072,
  8073,
  2,
  8074,
  8079,
  3,
  8080,
  8081,
  2,
  8082,
  8087,
  3,
  8088,
  8089,
  2,
  8090,
  8095,
  3,
  8096,
  8097,
  2,
  8098,
  8103,
  3,
  8104,
  8105,
  2,
  8106,
  8111,
  3,
  8112,
  8113,
  1,
  8114,
  8114,
  2,
  8115,
  8115,
  1,
  8116,
  8116,
  2,
  8118,
  8118,
  1,
  8119,
  8119,
  2,
  8120,
  8125,
  1,
  8127,
  8128,
  1,
  8129,
  8130,
  2,
  8131,
  8131,
  1,
  8132,
  8132,
  2,
  8134,
  8134,
  1,
  8135,
  8135,
  2,
  8136,
  8140,
  1,
  8141,
  8143,
  2,
  8144,
  8145,
  1,
  8146,
  8147,
  2,
  8150,
  8150,
  1,
  8151,
  8151,
  2,
  8152,
  8155,
  1,
  8157,
  8159,
  2,
  8160,
  8161,
  1,
  8162,
  8163,
  2,
  8164,
  8166,
  1,
  8167,
  8167,
  2,
  8168,
  8172,
  1,
  8173,
  8174,
  2,
  8178,
  8178,
  2,
  8179,
  8179,
  1,
  8180,
  8180,
  2,
  8182,
  8182,
  1,
  8183,
  8183,
  2,
  8184,
  8190,
  1,
  8215,
  8215,
  1,
  8254,
  8254,
  1,
  8400,
  8412,
  5,
  8417,
  8417,
  5,
  8421,
  8432,
  5,
  8491,
  8491,
  1,
  8602,
  8603,
  1,
  8622,
  8622,
  1,
  8653,
  8655,
  1,
  8708,
  8708,
  1,
  8713,
  8713,
  1,
  8716,
  8716,
  1,
  8740,
  8740,
  1,
  8742,
  8742,
  1,
  8769,
  8769,
  1,
  8772,
  8772,
  1,
  8775,
  8775,
  1,
  8777,
  8777,
  1,
  8800,
  8800,
  1,
  8802,
  8802,
  1,
  8813,
  8817,
  1,
  8820,
  8821,
  1,
  8824,
  8825,
  1,
  8832,
  8833,
  1,
  8836,
  8837,
  1,
  8840,
  8841,
  1,
  8876,
  8879,
  1,
  8928,
  8931,
  1,
  8938,
  8941,
  1,
  10972,
  10972,
  1,
  11503,
  11505,
  5,
  11647,
  11647,
  5,
  11744,
  11775,
  5,
  12330,
  12335,
  5,
  12364,
  12364,
  1,
  12366,
  12366,
  1,
  12368,
  12368,
  1,
  12370,
  12370,
  1,
  12372,
  12372,
  1,
  12374,
  12374,
  1,
  12376,
  12376,
  1,
  12378,
  12378,
  1,
  12380,
  12380,
  1,
  12382,
  12382,
  1,
  12384,
  12384,
  1,
  12386,
  12386,
  1,
  12389,
  12389,
  1,
  12391,
  12391,
  1,
  12393,
  12393,
  1,
  12400,
  12401,
  1,
  12403,
  12404,
  1,
  12406,
  12407,
  1,
  12409,
  12410,
  1,
  12412,
  12413,
  1,
  12436,
  12436,
  1,
  12441,
  12442,
  5,
  12443,
  12444,
  1,
  12446,
  12446,
  1,
  12460,
  12460,
  1,
  12462,
  12462,
  1,
  12464,
  12464,
  1,
  12466,
  12466,
  1,
  12468,
  12468,
  1,
  12470,
  12470,
  1,
  12472,
  12472,
  1,
  12474,
  12474,
  1,
  12476,
  12476,
  1,
  12478,
  12478,
  1,
  12480,
  12480,
  1,
  12482,
  12482,
  1,
  12485,
  12485,
  1,
  12487,
  12487,
  1,
  12489,
  12489,
  1,
  12496,
  12497,
  1,
  12499,
  12500,
  1,
  12502,
  12503,
  1,
  12505,
  12506,
  1,
  12508,
  12509,
  1,
  12532,
  12532,
  1,
  12535,
  12538,
  1,
  12542,
  12542,
  1,
  12595,
  12595,
  5,
  12597,
  12598,
  5,
  12602,
  12607,
  5,
  12623,
  12643,
  5,
  12910,
  12926,
  1,
  13060,
  13060,
  1,
  13063,
  13063,
  1,
  13072,
  13072,
  1,
  13086,
  13086,
  1,
  13089,
  13089,
  1,
  13106,
  13106,
  1,
  13115,
  13115,
  1,
  13120,
  13120,
  1,
  13131,
  13131,
  1,
  13134,
  13134,
  1,
  42607,
  42607,
  5,
  42612,
  42621,
  5,
  42654,
  42655,
  5,
  42736,
  42737,
  5,
  43014,
  43014,
  5,
  43052,
  43052,
  5,
  43204,
  43204,
  5,
  43232,
  43249,
  5,
  43307,
  43309,
  5,
  43347,
  43347,
  5,
  43443,
  43443,
  5,
  43456,
  43456,
  5,
  43696,
  43696,
  5,
  43698,
  43700,
  5,
  43703,
  43704,
  5,
  43710,
  43711,
  5,
  43713,
  43713,
  5,
  43766,
  43766,
  5,
  44013,
  44013,
  5,
  64285,
  64285,
  1,
  64286,
  64286,
  5,
  64287,
  64287,
  1,
  64298,
  64299,
  1,
  64300,
  64301,
  2,
  64302,
  64310,
  1,
  64312,
  64316,
  1,
  64318,
  64318,
  1,
  64320,
  64321,
  1,
  64323,
  64324,
  1,
  64326,
  64334,
  1,
  64420,
  64421,
  1,
  64432,
  64433,
  1,
  64603,
  64605,
  1,
  64606,
  64611,
  2,
  64656,
  64656,
  1,
  64729,
  64729,
  1,
  64754,
  64756,
  2,
  64828,
  64829,
  1,
  65056,
  65071,
  5,
  65097,
  65100,
  1,
  65136,
  65138,
  1,
  65140,
  65140,
  1,
  65142,
  65151,
  1,
  65153,
  65164,
  1,
  65269,
  65274,
  1,
  65438,
  65439,
  5,
  65443,
  65443,
  5,
  65445,
  65446,
  5,
  65450,
  65455,
  5,
  65474,
  65479,
  5,
  65482,
  65487,
  5,
  65490,
  65495,
  5,
  65498,
  65500,
  5,
  65507,
  65507,
  1,
  66045,
  66045,
  5,
  66272,
  66272,
  5,
  66422,
  66426,
  5,
  68109,
  68109,
  5,
  68111,
  68111,
  5,
  68152,
  68154,
  5,
  68159,
  68159,
  5,
  68325,
  68326,
  5,
  68900,
  68903,
  5,
  69291,
  69292,
  5,
  69373,
  69375,
  5,
  69446,
  69456,
  5,
  69506,
  69509,
  5,
  69702,
  69702,
  5,
  69744,
  69744,
  5,
  69759,
  69759,
  5,
  69786,
  69786,
  1,
  69788,
  69788,
  1,
  69803,
  69803,
  1,
  69817,
  69818,
  5,
  69888,
  69890,
  5,
  69927,
  69927,
  5,
  69934,
  69935,
  1,
  69939,
  69940,
  5,
  70003,
  70003,
  5,
  70080,
  70080,
  5,
  70090,
  70090,
  5,
  70197,
  70198,
  5,
  70377,
  70378,
  5,
  70459,
  70460,
  5,
  70462,
  70462,
  5,
  70475,
  70476,
  1,
  70477,
  70477,
  5,
  70487,
  70487,
  5,
  70502,
  70508,
  5,
  70512,
  70516,
  5,
  70722,
  70722,
  5,
  70726,
  70726,
  5,
  70750,
  70750,
  5,
  70832,
  70832,
  5,
  70842,
  70842,
  5,
  70843,
  70844,
  1,
  70845,
  70845,
  5,
  70846,
  70846,
  1,
  70850,
  70851,
  5,
  71087,
  71087,
  5,
  71098,
  71099,
  1,
  71103,
  71104,
  5,
  71231,
  71231,
  5,
  71350,
  71351,
  5,
  71467,
  71467,
  5,
  71737,
  71738,
  5,
  71984,
  71984,
  5,
  71992,
  71992,
  1,
  71997,
  71998,
  5,
  72003,
  72003,
  5,
  72160,
  72160,
  5,
  72244,
  72244,
  5,
  72263,
  72263,
  5,
  72345,
  72345,
  5,
  72767,
  72767,
  5,
  73026,
  73026,
  5,
  73028,
  73029,
  5,
  73111,
  73111,
  5,
  73537,
  73538,
  5,
  92912,
  92916,
  5,
  92976,
  92982,
  5,
  94192,
  94193,
  5,
  113822,
  113822,
  5,
  119134,
  119135,
  1,
  119136,
  119140,
  2,
  119141,
  119145,
  5,
  119149,
  119154,
  5,
  119163,
  119170,
  5,
  119173,
  119179,
  5,
  119210,
  119213,
  5,
  119227,
  119228,
  1,
  119229,
  119232,
  2,
  119362,
  119364,
  5,
  122880,
  122886,
  5,
  122888,
  122904,
  5,
  122907,
  122913,
  5,
  122915,
  122916,
  5,
  122918,
  122922,
  5,
  123023,
  123023,
  5,
  123184,
  123190,
  5,
  123566,
  123566,
  5,
  123628,
  123631,
  5,
  124140,
  124143,
  5,
  125136,
  125142,
  5,
  125252,
  125258,
  5,
  127507,
  127507,
  1
]);

// packages/protocol-types/src/unicode15-table.ts
var UNICODE_15_UNASSIGNED_RANGES = Object.freeze([
  888,
  889,
  896,
  899,
  907,
  907,
  909,
  909,
  930,
  930,
  1328,
  1328,
  1367,
  1368,
  1419,
  1420,
  1424,
  1424,
  1480,
  1487,
  1515,
  1518,
  1525,
  1535,
  1806,
  1806,
  1867,
  1868,
  1970,
  1983,
  2043,
  2044,
  2094,
  2095,
  2111,
  2111,
  2140,
  2141,
  2143,
  2143,
  2155,
  2159,
  2191,
  2191,
  2194,
  2199,
  2436,
  2436,
  2445,
  2446,
  2449,
  2450,
  2473,
  2473,
  2481,
  2481,
  2483,
  2485,
  2490,
  2491,
  2501,
  2502,
  2505,
  2506,
  2511,
  2518,
  2520,
  2523,
  2526,
  2526,
  2532,
  2533,
  2559,
  2560,
  2564,
  2564,
  2571,
  2574,
  2577,
  2578,
  2601,
  2601,
  2609,
  2609,
  2612,
  2612,
  2615,
  2615,
  2618,
  2619,
  2621,
  2621,
  2627,
  2630,
  2633,
  2634,
  2638,
  2640,
  2642,
  2648,
  2653,
  2653,
  2655,
  2661,
  2679,
  2688,
  2692,
  2692,
  2702,
  2702,
  2706,
  2706,
  2729,
  2729,
  2737,
  2737,
  2740,
  2740,
  2746,
  2747,
  2758,
  2758,
  2762,
  2762,
  2766,
  2767,
  2769,
  2783,
  2788,
  2789,
  2802,
  2808,
  2816,
  2816,
  2820,
  2820,
  2829,
  2830,
  2833,
  2834,
  2857,
  2857,
  2865,
  2865,
  2868,
  2868,
  2874,
  2875,
  2885,
  2886,
  2889,
  2890,
  2894,
  2900,
  2904,
  2907,
  2910,
  2910,
  2916,
  2917,
  2936,
  2945,
  2948,
  2948,
  2955,
  2957,
  2961,
  2961,
  2966,
  2968,
  2971,
  2971,
  2973,
  2973,
  2976,
  2978,
  2981,
  2983,
  2987,
  2989,
  3002,
  3005,
  3011,
  3013,
  3017,
  3017,
  3022,
  3023,
  3025,
  3030,
  3032,
  3045,
  3067,
  3071,
  3085,
  3085,
  3089,
  3089,
  3113,
  3113,
  3130,
  3131,
  3141,
  3141,
  3145,
  3145,
  3150,
  3156,
  3159,
  3159,
  3163,
  3164,
  3166,
  3167,
  3172,
  3173,
  3184,
  3190,
  3213,
  3213,
  3217,
  3217,
  3241,
  3241,
  3252,
  3252,
  3258,
  3259,
  3269,
  3269,
  3273,
  3273,
  3278,
  3284,
  3287,
  3292,
  3295,
  3295,
  3300,
  3301,
  3312,
  3312,
  3316,
  3327,
  3341,
  3341,
  3345,
  3345,
  3397,
  3397,
  3401,
  3401,
  3408,
  3411,
  3428,
  3429,
  3456,
  3456,
  3460,
  3460,
  3479,
  3481,
  3506,
  3506,
  3516,
  3516,
  3518,
  3519,
  3527,
  3529,
  3531,
  3534,
  3541,
  3541,
  3543,
  3543,
  3552,
  3557,
  3568,
  3569,
  3573,
  3584,
  3643,
  3646,
  3676,
  3712,
  3715,
  3715,
  3717,
  3717,
  3723,
  3723,
  3748,
  3748,
  3750,
  3750,
  3774,
  3775,
  3781,
  3781,
  3783,
  3783,
  3791,
  3791,
  3802,
  3803,
  3808,
  3839,
  3912,
  3912,
  3949,
  3952,
  3992,
  3992,
  4029,
  4029,
  4045,
  4045,
  4059,
  4095,
  4294,
  4294,
  4296,
  4300,
  4302,
  4303,
  4681,
  4681,
  4686,
  4687,
  4695,
  4695,
  4697,
  4697,
  4702,
  4703,
  4745,
  4745,
  4750,
  4751,
  4785,
  4785,
  4790,
  4791,
  4799,
  4799,
  4801,
  4801,
  4806,
  4807,
  4823,
  4823,
  4881,
  4881,
  4886,
  4887,
  4955,
  4956,
  4989,
  4991,
  5018,
  5023,
  5110,
  5111,
  5118,
  5119,
  5789,
  5791,
  5881,
  5887,
  5910,
  5918,
  5943,
  5951,
  5972,
  5983,
  5997,
  5997,
  6001,
  6001,
  6004,
  6015,
  6110,
  6111,
  6122,
  6127,
  6138,
  6143,
  6170,
  6175,
  6265,
  6271,
  6315,
  6319,
  6390,
  6399,
  6431,
  6431,
  6444,
  6447,
  6460,
  6463,
  6465,
  6467,
  6510,
  6511,
  6517,
  6527,
  6572,
  6575,
  6602,
  6607,
  6619,
  6621,
  6684,
  6685,
  6751,
  6751,
  6781,
  6782,
  6794,
  6799,
  6810,
  6815,
  6830,
  6831,
  6863,
  6911,
  6989,
  6991,
  7039,
  7039,
  7156,
  7163,
  7224,
  7226,
  7242,
  7244,
  7305,
  7311,
  7355,
  7356,
  7368,
  7375,
  7419,
  7423,
  7958,
  7959,
  7966,
  7967,
  8006,
  8007,
  8014,
  8015,
  8024,
  8024,
  8026,
  8026,
  8028,
  8028,
  8030,
  8030,
  8062,
  8063,
  8117,
  8117,
  8133,
  8133,
  8148,
  8149,
  8156,
  8156,
  8176,
  8177,
  8181,
  8181,
  8191,
  8191,
  8293,
  8293,
  8306,
  8307,
  8335,
  8335,
  8349,
  8351,
  8385,
  8399,
  8433,
  8447,
  8588,
  8591,
  9255,
  9279,
  9291,
  9311,
  11124,
  11125,
  11158,
  11158,
  11508,
  11512,
  11558,
  11558,
  11560,
  11564,
  11566,
  11567,
  11624,
  11630,
  11633,
  11646,
  11671,
  11679,
  11687,
  11687,
  11695,
  11695,
  11703,
  11703,
  11711,
  11711,
  11719,
  11719,
  11727,
  11727,
  11735,
  11735,
  11743,
  11743,
  11870,
  11903,
  11930,
  11930,
  12020,
  12031,
  12246,
  12271,
  12284,
  12287,
  12352,
  12352,
  12439,
  12440,
  12544,
  12548,
  12592,
  12592,
  12687,
  12687,
  12772,
  12783,
  12831,
  12831,
  42125,
  42127,
  42183,
  42191,
  42540,
  42559,
  42744,
  42751,
  42955,
  42959,
  42962,
  42962,
  42964,
  42964,
  42970,
  42993,
  43053,
  43055,
  43066,
  43071,
  43128,
  43135,
  43206,
  43213,
  43226,
  43231,
  43348,
  43358,
  43389,
  43391,
  43470,
  43470,
  43482,
  43485,
  43519,
  43519,
  43575,
  43583,
  43598,
  43599,
  43610,
  43611,
  43715,
  43738,
  43767,
  43776,
  43783,
  43784,
  43791,
  43792,
  43799,
  43807,
  43815,
  43815,
  43823,
  43823,
  43884,
  43887,
  44014,
  44015,
  44026,
  44031,
  55204,
  55215,
  55239,
  55242,
  55292,
  55295,
  64110,
  64111,
  64218,
  64255,
  64263,
  64274,
  64280,
  64284,
  64311,
  64311,
  64317,
  64317,
  64319,
  64319,
  64322,
  64322,
  64325,
  64325,
  64451,
  64466,
  64912,
  64913,
  64968,
  64974,
  65050,
  65055,
  65107,
  65107,
  65127,
  65127,
  65132,
  65135,
  65141,
  65141,
  65277,
  65278,
  65280,
  65280,
  65471,
  65473,
  65480,
  65481,
  65488,
  65489,
  65496,
  65497,
  65501,
  65503,
  65511,
  65511,
  65519,
  65528,
  65548,
  65548,
  65575,
  65575,
  65595,
  65595,
  65598,
  65598,
  65614,
  65615,
  65630,
  65663,
  65787,
  65791,
  65795,
  65798,
  65844,
  65846,
  65935,
  65935,
  65949,
  65951,
  65953,
  65999,
  66046,
  66175,
  66205,
  66207,
  66257,
  66271,
  66300,
  66303,
  66340,
  66348,
  66379,
  66383,
  66427,
  66431,
  66462,
  66462,
  66500,
  66503,
  66518,
  66559,
  66718,
  66719,
  66730,
  66735,
  66772,
  66775,
  66812,
  66815,
  66856,
  66863,
  66916,
  66926,
  66939,
  66939,
  66955,
  66955,
  66963,
  66963,
  66966,
  66966,
  66978,
  66978,
  66994,
  66994,
  67002,
  67002,
  67005,
  67071,
  67383,
  67391,
  67414,
  67423,
  67432,
  67455,
  67462,
  67462,
  67505,
  67505,
  67515,
  67583,
  67590,
  67591,
  67593,
  67593,
  67638,
  67638,
  67641,
  67643,
  67645,
  67646,
  67670,
  67670,
  67743,
  67750,
  67760,
  67807,
  67827,
  67827,
  67830,
  67834,
  67868,
  67870,
  67898,
  67902,
  67904,
  67967,
  68024,
  68027,
  68048,
  68049,
  68100,
  68100,
  68103,
  68107,
  68116,
  68116,
  68120,
  68120,
  68150,
  68151,
  68155,
  68158,
  68169,
  68175,
  68185,
  68191,
  68256,
  68287,
  68327,
  68330,
  68343,
  68351,
  68406,
  68408,
  68438,
  68439,
  68467,
  68471,
  68498,
  68504,
  68509,
  68520,
  68528,
  68607,
  68681,
  68735,
  68787,
  68799,
  68851,
  68857,
  68904,
  68911,
  68922,
  69215,
  69247,
  69247,
  69290,
  69290,
  69294,
  69295,
  69298,
  69372,
  69416,
  69423,
  69466,
  69487,
  69514,
  69551,
  69580,
  69599,
  69623,
  69631,
  69710,
  69713,
  69750,
  69758,
  69827,
  69836,
  69838,
  69839,
  69865,
  69871,
  69882,
  69887,
  69941,
  69941,
  69960,
  69967,
  70007,
  70015,
  70112,
  70112,
  70133,
  70143,
  70162,
  70162,
  70210,
  70271,
  70279,
  70279,
  70281,
  70281,
  70286,
  70286,
  70302,
  70302,
  70314,
  70319,
  70379,
  70383,
  70394,
  70399,
  70404,
  70404,
  70413,
  70414,
  70417,
  70418,
  70441,
  70441,
  70449,
  70449,
  70452,
  70452,
  70458,
  70458,
  70469,
  70470,
  70473,
  70474,
  70478,
  70479,
  70481,
  70486,
  70488,
  70492,
  70500,
  70501,
  70509,
  70511,
  70517,
  70655,
  70748,
  70748,
  70754,
  70783,
  70856,
  70863,
  70874,
  71039,
  71094,
  71095,
  71134,
  71167,
  71237,
  71247,
  71258,
  71263,
  71277,
  71295,
  71354,
  71359,
  71370,
  71423,
  71451,
  71452,
  71468,
  71471,
  71495,
  71679,
  71740,
  71839,
  71923,
  71934,
  71943,
  71944,
  71946,
  71947,
  71956,
  71956,
  71959,
  71959,
  71990,
  71990,
  71993,
  71994,
  72007,
  72015,
  72026,
  72095,
  72104,
  72105,
  72152,
  72153,
  72165,
  72191,
  72264,
  72271,
  72355,
  72367,
  72441,
  72447,
  72458,
  72703,
  72713,
  72713,
  72759,
  72759,
  72774,
  72783,
  72813,
  72815,
  72848,
  72849,
  72872,
  72872,
  72887,
  72959,
  72967,
  72967,
  72970,
  72970,
  73015,
  73017,
  73019,
  73019,
  73022,
  73022,
  73032,
  73039,
  73050,
  73055,
  73062,
  73062,
  73065,
  73065,
  73103,
  73103,
  73106,
  73106,
  73113,
  73119,
  73130,
  73439,
  73465,
  73471,
  73489,
  73489,
  73531,
  73533,
  73562,
  73647,
  73649,
  73663,
  73714,
  73726,
  74650,
  74751,
  74863,
  74863,
  74869,
  74879,
  75076,
  77711,
  77811,
  77823,
  78934,
  82943,
  83527,
  92159,
  92729,
  92735,
  92767,
  92767,
  92778,
  92781,
  92863,
  92863,
  92874,
  92879,
  92910,
  92911,
  92918,
  92927,
  92998,
  93007,
  93018,
  93018,
  93026,
  93026,
  93048,
  93052,
  93072,
  93759,
  93851,
  93951,
  94027,
  94030,
  94088,
  94094,
  94112,
  94175,
  94181,
  94191,
  94194,
  94207,
  100344,
  100351,
  101590,
  101631,
  101641,
  110575,
  110580,
  110580,
  110588,
  110588,
  110591,
  110591,
  110883,
  110897,
  110899,
  110927,
  110931,
  110932,
  110934,
  110947,
  110952,
  110959,
  111356,
  113663,
  113771,
  113775,
  113789,
  113791,
  113801,
  113807,
  113818,
  113819,
  113828,
  118527,
  118574,
  118575,
  118599,
  118607,
  118724,
  118783,
  119030,
  119039,
  119079,
  119080,
  119275,
  119295,
  119366,
  119487,
  119508,
  119519,
  119540,
  119551,
  119639,
  119647,
  119673,
  119807,
  119893,
  119893,
  119965,
  119965,
  119968,
  119969,
  119971,
  119972,
  119975,
  119976,
  119981,
  119981,
  119994,
  119994,
  119996,
  119996,
  120004,
  120004,
  120070,
  120070,
  120075,
  120076,
  120085,
  120085,
  120093,
  120093,
  120122,
  120122,
  120127,
  120127,
  120133,
  120133,
  120135,
  120137,
  120145,
  120145,
  120486,
  120487,
  120780,
  120781,
  121484,
  121498,
  121504,
  121504,
  121520,
  122623,
  122655,
  122660,
  122667,
  122879,
  122887,
  122887,
  122905,
  122906,
  122914,
  122914,
  122917,
  122917,
  122923,
  122927,
  122990,
  123022,
  123024,
  123135,
  123181,
  123183,
  123198,
  123199,
  123210,
  123213,
  123216,
  123535,
  123567,
  123583,
  123642,
  123646,
  123648,
  124111,
  124154,
  124895,
  124903,
  124903,
  124908,
  124908,
  124911,
  124911,
  124927,
  124927,
  125125,
  125126,
  125143,
  125183,
  125260,
  125263,
  125274,
  125277,
  125280,
  126064,
  126133,
  126208,
  126270,
  126463,
  126468,
  126468,
  126496,
  126496,
  126499,
  126499,
  126501,
  126502,
  126504,
  126504,
  126515,
  126515,
  126520,
  126520,
  126522,
  126522,
  126524,
  126529,
  126531,
  126534,
  126536,
  126536,
  126538,
  126538,
  126540,
  126540,
  126544,
  126544,
  126547,
  126547,
  126549,
  126550,
  126552,
  126552,
  126554,
  126554,
  126556,
  126556,
  126558,
  126558,
  126560,
  126560,
  126563,
  126563,
  126565,
  126566,
  126571,
  126571,
  126579,
  126579,
  126584,
  126584,
  126589,
  126589,
  126591,
  126591,
  126602,
  126602,
  126620,
  126624,
  126628,
  126628,
  126634,
  126634,
  126652,
  126703,
  126706,
  126975,
  127020,
  127023,
  127124,
  127135,
  127151,
  127152,
  127168,
  127168,
  127184,
  127184,
  127222,
  127231,
  127406,
  127461,
  127491,
  127503,
  127548,
  127551,
  127561,
  127567,
  127570,
  127583,
  127590,
  127743,
  128728,
  128731,
  128749,
  128751,
  128765,
  128767,
  128887,
  128890,
  128986,
  128991,
  129004,
  129007,
  129009,
  129023,
  129036,
  129039,
  129096,
  129103,
  129114,
  129119,
  129160,
  129167,
  129198,
  129199,
  129202,
  129279,
  129620,
  129631,
  129646,
  129647,
  129661,
  129663,
  129673,
  129679,
  129726,
  129726,
  129734,
  129741,
  129756,
  129759,
  129769,
  129775,
  129785,
  129791,
  129939,
  129939,
  129995,
  130031,
  130042,
  131069,
  173792,
  173823,
  177978,
  177983,
  178206,
  178207,
  183970,
  183983,
  191457,
  194559,
  195102,
  196605,
  201547,
  201551,
  205744,
  262141,
  262144,
  327677,
  327680,
  393213,
  393216,
  458749,
  458752,
  524285,
  524288,
  589821,
  589824,
  655357,
  655360,
  720893,
  720896,
  786429,
  786432,
  851965,
  851968,
  917501,
  917504,
  917504,
  917506,
  917535,
  917632,
  917759,
  918e3,
  983037
]);

// packages/protocol-types/src/text.ts
function assertUnicodeScalarString(value, path) {
  for (let index = 0; index < value.length; index += 1) {
    const codeUnit = value.charCodeAt(index);
    if (codeUnit >= 55296 && codeUnit <= 56319) {
      const following = value.charCodeAt(index + 1);
      if (!(following >= 56320 && following <= 57343)) {
        validationError(path, "must contain only valid Unicode scalar values");
      }
      index += 1;
      continue;
    }
    if (codeUnit >= 56320 && codeUnit <= 57343) {
      validationError(path, "must contain only valid Unicode scalar values");
    }
  }
  return value;
}
var runtimeNormalizesUnicode15 = "\u0300\u{10EFD}".normalize("NFC") === "\u{10EFD}\u0300";
var unicode15UnassignedLowPlanes = new Uint32Array(131072 / 32);
for (let index = 0; index < UNICODE_15_UNASSIGNED_RANGES.length; index += 2) {
  const first = UNICODE_15_UNASSIGNED_RANGES[index] ?? 0;
  const last = Math.min(UNICODE_15_UNASSIGNED_RANGES[index + 1] ?? 0, 131071);
  for (let codePoint = first; codePoint <= last; ) {
    const word = codePoint >>> 5;
    const bit = codePoint & 31;
    const span = Math.min(32 - bit, last - codePoint + 1);
    const mask = span === 32 ? 4294967295 : (1 << span) - 1 << bit;
    unicode15UnassignedLowPlanes[word] = (unicode15UnassignedLowPlanes[word] ?? 0) | mask;
    codePoint += span;
  }
}
var atOrAboveFirstUnassigned = /[^\0-\u{377}]/u;
function unassignedInUnicode15(codePoint) {
  if (codePoint <= 131071) {
    return ((unicode15UnassignedLowPlanes[codePoint >>> 5] ?? 0) & 1 << (codePoint & 31)) !== 0;
  }
  let low = 0;
  let high = UNICODE_15_UNASSIGNED_RANGES.length / 2;
  while (low < high) {
    const middle = low + high >>> 1;
    if ((UNICODE_15_UNASSIGNED_RANGES[middle * 2 + 1] ?? 0) < codePoint) {
      low = middle + 1;
    } else {
      high = middle;
    }
  }
  return (UNICODE_15_UNASSIGNED_RANGES[low * 2] ?? Number.POSITIVE_INFINITY) <= codePoint;
}
var maximumNonStarters = 30;
var nonStarterCounts = new Uint8Array(
  (UNICODE_15_NON_STARTER_RANGES[UNICODE_15_NON_STARTER_RANGES.length - 2] ?? -1) + 1
);
for (let index = 0; index < UNICODE_15_NON_STARTER_RANGES.length; index += 3) {
  nonStarterCounts.fill(
    UNICODE_15_NON_STARTER_RANGES[index + 2] ?? 0,
    UNICODE_15_NON_STARTER_RANGES[index] ?? 0,
    (UNICODE_15_NON_STARTER_RANGES[index + 1] ?? -1) + 1
  );
}
var atOrAboveFirstNonStarterCount = /[^\0-\xA7]/u;
function exceedsNonStarterLimit(value) {
  if (value.length <= maximumNonStarters / 3 || !atOrAboveFirstNonStarterCount.test(value)) {
    return false;
  }
  let run = 0;
  for (let index = 0; index < value.length; index += 1) {
    let codePoint = value.charCodeAt(index);
    if (codePoint >= 55296 && codePoint <= 56319) {
      const following = value.charCodeAt(index + 1);
      if (following >= 56320 && following <= 57343) {
        codePoint = 65536 + (codePoint - 55296 << 10) + (following - 56320);
        index += 1;
      }
    }
    let counts;
    if (codePoint >= 44032 && codePoint <= 55203) {
      counts = (codePoint - 44032) % 28 === 0 ? 1 : 2;
    } else {
      counts = nonStarterCounts[codePoint] ?? 0;
    }
    const lead = counts >>> 2;
    run += lead;
    if (run > maximumNonStarters) {
      return true;
    }
    if (lead === 0) {
      run = counts & 3;
    }
  }
  return false;
}
function normalizeUnicode15(value) {
  if (!runtimeNormalizesUnicode15) {
    throw new Error("canonical text requires a Unicode 15.0.0 or later normalizer");
  }
  if (!atOrAboveFirstUnassigned.test(value)) {
    return value.normalize("NFC");
  }
  let pieces;
  let segmentStart = 0;
  for (let index = 0; index < value.length; index += 1) {
    let codePoint = value.charCodeAt(index);
    let width = 1;
    if (codePoint >= 55296 && codePoint <= 56319) {
      const following = value.charCodeAt(index + 1);
      if (following >= 56320 && following <= 57343) {
        codePoint = 65536 + (codePoint - 55296 << 10) + (following - 56320);
        width = 2;
      }
    }
    if (unassignedInUnicode15(codePoint)) {
      pieces ??= [];
      pieces.push(value.slice(segmentStart, index).normalize("NFC"), value.slice(index, index + width));
      segmentStart = index + width;
    }
    index += width - 1;
  }
  if (pieces === void 0) {
    return value.normalize("NFC");
  }
  pieces.push(value.slice(segmentStart).normalize("NFC"));
  return pieces.join("");
}
function normalizeCanonicalText(value, path = "$") {
  if (exceedsNonStarterLimit(value)) {
    validationError(path, "text must not contain more than 30 consecutive non-starters");
  }
  return normalizeUnicode15(value);
}
function isCanonicalText(value) {
  return !exceedsNonStarterLimit(value) && normalizeUnicode15(value) === value;
}

// packages/protocol-types/src/cbor.ts
var DEFAULT_MAX_DEPTH = 64;
var DEFAULT_MAX_DECODED_ITEMS = 1e6;
var textEncoder = new TextEncoder();
var textDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
function checkedLimit(value, fallback, name) {
  const resolved = value ?? fallback;
  if (!Number.isSafeInteger(resolved) || resolved < 0) {
    validationError(`options.${name}`, "must be a non-negative safe integer");
  }
  return resolved;
}
function normalize(value, path, depth, maxDepth, itemBudget, seen) {
  if (depth > maxDepth) {
    validationError(path, `maximum depth ${maxDepth} exceeded`);
  }
  if (itemBudget.items >= itemBudget.maxItems) {
    validationError(path, `encoded item limit ${itemBudget.maxItems} exceeded`);
  }
  itemBudget.items += 1;
  if (value === null || typeof value === "boolean") {
    return value;
  }
  if (typeof value === "string") {
    assertUnicodeScalarString(value, path);
    return normalizeCanonicalText(value, path);
  }
  if (typeof value === "number") {
    if (Object.is(value, -0)) {
      validationError(path, "negative zero is unsupported");
    }
    if (!Number.isSafeInteger(value)) {
      validationError(path, "numbers must be safe integers; floating-point values are unsupported");
    }
    return value;
  }
  if (value instanceof Uint8Array) {
    if (Object.getPrototypeOf(value) !== Uint8Array.prototype) {
      validationError(path, "bytes must be an exact Uint8Array");
    }
    const backing = value.buffer;
    if (!(backing instanceof ArrayBuffer) || Object.getPrototypeOf(backing) !== ArrayBuffer.prototype) {
      validationError(path, "bytes must use an ordinary ArrayBuffer");
    }
    if (value.byteOffset !== 0 || value.byteLength !== backing.byteLength) {
      validationError(path, "bytes must cover their full backing buffer");
    }
    if (seen.has(value)) {
      validationError(path, "cyclic or repeated object references are unsupported");
    }
    if (seen.has(backing)) {
      validationError(path, "repeated byte storage is unsupported");
    }
    seen.add(value);
    seen.add(backing);
    return new Uint8Array(value);
  }
  if (typeof value !== "object") {
    validationError(path, `unsupported value type ${typeof value}`);
  }
  if (seen.has(value)) {
    validationError(path, "cyclic or repeated object references are unsupported");
  }
  seen.add(value);
  if (Array.isArray(value)) {
    if (Object.getPrototypeOf(value) !== Array.prototype) {
      validationError(path, "must be a plain array");
    }
    const ownKeys = Reflect.ownKeys(value);
    for (const key of ownKeys) {
      if (key === "length") {
        continue;
      }
      if (typeof key !== "string" || !/^(0|[1-9][0-9]*)$/.test(key)) {
        validationError(path, "arrays cannot have custom properties");
      }
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      if (descriptor === void 0 || !descriptor.enumerable || !("value" in descriptor)) {
        validationError(`${path}[${key}]`, "must be an enumerable data property");
      }
    }
    if (Object.keys(value).length !== value.length) {
      validationError(path, "sparse arrays are unsupported");
    }
    const result2 = [];
    for (let index = 0; index < value.length; index += 1) {
      const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
      if (descriptor === void 0 || !("value" in descriptor)) {
        validationError(`${path}[${index}]`, "must be a data property");
      }
      result2.push(normalize(
        descriptor.value,
        `${path}[${index}]`,
        depth + 1,
        maxDepth,
        itemBudget,
        seen
      ));
    }
    return result2;
  }
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) {
    validationError(path, "must be a plain object");
  }
  for (const key of Reflect.ownKeys(value)) {
    if (typeof key !== "string") {
      validationError(path, "symbol keys are unsupported");
    }
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (descriptor === void 0 || !descriptor.enumerable || !("value" in descriptor)) {
      validationError(`${path}.${key}`, "must be an enumerable data property");
    }
  }
  const record = value;
  const result = {};
  const normalizedKeys = /* @__PURE__ */ new Set();
  for (const key of Object.keys(record)) {
    if (itemBudget.items >= itemBudget.maxItems) {
      validationError(path, `encoded item limit ${itemBudget.maxItems} exceeded`);
    }
    itemBudget.items += 1;
    assertUnicodeScalarString(key, `${path}.${key}`);
    const normalizedKey = normalizeCanonicalText(key, `${path}.${key}`);
    if (normalizedKeys.has(normalizedKey)) {
      validationError(path, `duplicate normalized key ${JSON.stringify(normalizedKey)}`);
    }
    normalizedKeys.add(normalizedKey);
    Object.defineProperty(result, normalizedKey, {
      configurable: true,
      enumerable: true,
      value: normalize(
        record[key],
        `${path}.${key}`,
        depth + 1,
        maxDepth,
        itemBudget,
        seen
      ),
      writable: true
    });
  }
  return result;
}
function normalizeProtocolValue(value, options = {}) {
  const maxDepth = checkedLimit(options.maxDepth, DEFAULT_MAX_DEPTH, "maxDepth");
  const maxItems = checkedLimit(
    options.maxItems,
    Number.MAX_SAFE_INTEGER,
    "maxItems"
  );
  return normalize(
    value,
    "$",
    0,
    maxDepth,
    { items: 0, maxItems },
    /* @__PURE__ */ new WeakSet()
  );
}
var ByteWriter = class {
  #chunks = [];
  #maxBytes;
  #pendingBytes = [];
  #length = 0;
  constructor(maxBytes) {
    this.#maxBytes = maxBytes;
  }
  push(byte) {
    if (this.#length >= this.#maxBytes) {
      validationError("$", `encoded size exceeds ${this.#maxBytes} bytes`);
    }
    this.#pendingBytes.push(byte);
    this.#length += 1;
  }
  pushBytes(bytes) {
    if (this.#length + bytes.byteLength > this.#maxBytes) {
      validationError("$", `encoded size exceeds ${this.#maxBytes} bytes`);
    }
    if (bytes.byteLength === 0) {
      return;
    }
    this.#flushPendingBytes();
    this.#chunks.push(bytes);
    this.#length += bytes.byteLength;
  }
  finish() {
    this.#flushPendingBytes();
    const result = new Uint8Array(this.#length);
    let offset = 0;
    for (const chunk of this.#chunks) {
      result.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return result;
  }
  #flushPendingBytes() {
    if (this.#pendingBytes.length === 0) {
      return;
    }
    this.#chunks.push(Uint8Array.from(this.#pendingBytes));
    this.#pendingBytes.length = 0;
  }
};
function writeArgument(writer, major, argument) {
  const prefix = major << 5;
  if (argument < 24n) {
    writer.push(prefix | Number(argument));
    return;
  }
  if (argument <= 0xffn) {
    writer.push(prefix | 24);
    writer.push(Number(argument));
    return;
  }
  if (argument <= 0xffffn) {
    writer.push(prefix | 25);
    writer.push(Number(argument >> 8n));
    writer.push(Number(argument & 0xffn));
    return;
  }
  if (argument <= 0xffffffffn) {
    writer.push(prefix | 26);
    for (let shift = 24n; shift >= 0n; shift -= 8n) {
      writer.push(Number(argument >> shift & 0xffn));
    }
    return;
  }
  writer.push(prefix | 27);
  for (let shift = 56n; shift >= 0n; shift -= 8n) {
    writer.push(Number(argument >> shift & 0xffn));
  }
}
function compareBytes(left, right) {
  const length = Math.min(left.byteLength, right.byteLength);
  for (let index = 0; index < length; index += 1) {
    const leftByte = left[index];
    const rightByte = right[index];
    if (leftByte === void 0 || rightByte === void 0) {
      validationError("$", "internal byte comparison exceeded its input");
    }
    const difference = leftByte - rightByte;
    if (difference !== 0) {
      return difference;
    }
  }
  return left.byteLength - right.byteLength;
}
function writeValue(writer, value) {
  if (value === null) {
    writer.push(246);
    return;
  }
  if (typeof value === "boolean") {
    writer.push(value ? 245 : 244);
    return;
  }
  if (typeof value === "number") {
    if (value >= 0) {
      writeArgument(writer, 0, BigInt(value));
    } else {
      writeArgument(writer, 1, BigInt(-1 - value));
    }
    return;
  }
  if (typeof value === "string") {
    const bytes = textEncoder.encode(value);
    writeArgument(writer, 3, BigInt(bytes.byteLength));
    writer.pushBytes(bytes);
    return;
  }
  if (value instanceof Uint8Array) {
    writeArgument(writer, 2, BigInt(value.byteLength));
    writer.pushBytes(value);
    return;
  }
  if (Array.isArray(value)) {
    writeArgument(writer, 4, BigInt(value.length));
    for (const entry of value) {
      writeValue(writer, entry);
    }
    return;
  }
  const entries2 = Object.keys(value).map((key) => {
    const keyBytes = textEncoder.encode(key);
    const keyWriter = new ByteWriter(Number.MAX_SAFE_INTEGER);
    writeArgument(keyWriter, 3, BigInt(keyBytes.byteLength));
    keyWriter.pushBytes(keyBytes);
    return { encodedKey: keyWriter.finish(), key };
  });
  entries2.sort((left, right) => {
    const lengthDifference = left.encodedKey.byteLength - right.encodedKey.byteLength;
    return lengthDifference === 0 ? compareBytes(left.encodedKey, right.encodedKey) : lengthDifference;
  });
  writeArgument(writer, 5, BigInt(entries2.length));
  for (const entry of entries2) {
    writer.pushBytes(entry.encodedKey);
    const item = value[entry.key];
    if (item === void 0) {
      validationError(`$.${entry.key}`, "unsupported undefined value");
    }
    writeValue(writer, item);
  }
}
function encodeCanonicalCbor(value, options = {}) {
  const maxDepth = checkedLimit(options.maxDepth, DEFAULT_MAX_DEPTH, "maxDepth");
  const maxBytes = checkedLimit(options.maxBytes, Number.MAX_SAFE_INTEGER, "maxBytes");
  const maxItems = checkedLimit(
    options.maxItems,
    Number.MAX_SAFE_INTEGER,
    "maxItems"
  );
  const normalized = normalizeProtocolValue(value, { maxDepth, maxItems });
  const writer = new ByteWriter(maxBytes);
  writeValue(writer, normalized);
  return writer.finish();
}
var CanonicalCborDecoder = class {
  #bytes;
  #maxDepth;
  #maxItems;
  #items = 0;
  #offset = 0;
  constructor(bytes, maxDepth, maxItems) {
    this.#bytes = bytes;
    this.#maxDepth = maxDepth;
    this.#maxItems = maxItems;
  }
  decode() {
    const result = this.#readValue("$", 0);
    if (this.#offset !== this.#bytes.byteLength) {
      validationError("$", "trailing bytes after the canonical CBOR value");
    }
    return result;
  }
  #readValue(path, depth) {
    if (depth > this.#maxDepth) {
      validationError(path, `maximum depth ${this.#maxDepth} exceeded`);
    }
    if (this.#items >= this.#maxItems) {
      validationError(path, `decoded item limit ${this.#maxItems} exceeded`);
    }
    this.#items += 1;
    const initial = this.#readByte(path);
    const major = initial >> 5;
    const additional = initial & 31;
    if (major === 7) {
      if (initial === 244) {
        return false;
      }
      if (initial === 245) {
        return true;
      }
      if (initial === 246) {
        return null;
      }
      if (additional >= 28 && additional <= 30) {
        validationError(path, "reserved CBOR additional information is unsupported");
      }
      validationError(path, "unsupported CBOR simple, floating-point, or break value");
    }
    if (major === 6) {
      validationError(path, "CBOR tags are unsupported");
    }
    const argument = this.#readArgument(additional, path);
    if (major === 0) {
      if (argument > BigInt(Number.MAX_SAFE_INTEGER)) {
        validationError(path, "integer must be a safe integer");
      }
      return Number(argument);
    }
    if (major === 1) {
      const value = -1n - argument;
      if (value < BigInt(Number.MIN_SAFE_INTEGER)) {
        validationError(path, "integer must be a safe integer");
      }
      return Number(value);
    }
    if (major === 2 || major === 3) {
      const remaining = this.#bytes.byteLength - this.#offset;
      if (argument > BigInt(remaining)) {
        validationError(
          path,
          `declared ${major === 2 ? "byte string" : "text string"} length exceeds remaining input`
        );
      }
      const length = Number(argument);
      const start = this.#offset;
      this.#offset += length;
      const encoded = this.#bytes.subarray(start, this.#offset);
      if (major === 2) {
        return encoded.slice();
      }
      let value;
      try {
        value = textDecoder.decode(encoded);
      } catch {
        validationError(path, "text string must contain valid UTF-8");
      }
      assertUnicodeScalarString(value, path);
      if (!isCanonicalText(value)) {
        validationError(path, "text string must already be NFC-normalized");
      }
      return value;
    }
    if (major === 4) {
      const remaining = this.#bytes.byteLength - this.#offset;
      const availableItems = this.#maxItems - this.#items;
      if (argument > BigInt(remaining)) {
        validationError(path, "declared array length exceeds remaining input");
      }
      if (argument > BigInt(availableItems)) {
        validationError(path, `decoded item limit ${this.#maxItems} exceeded`);
      }
      const length = Number(argument);
      const result = [];
      for (let index = 0; index < length; index += 1) {
        result.push(this.#readValue(`${path}[${index}]`, depth + 1));
      }
      return result;
    }
    if (major === 5) {
      const remaining = this.#bytes.byteLength - this.#offset;
      const availableItems = this.#maxItems - this.#items;
      if (argument * 2n > BigInt(remaining)) {
        validationError(path, "declared map length exceeds remaining input");
      }
      if (argument * 2n > BigInt(availableItems)) {
        validationError(path, `decoded item limit ${this.#maxItems} exceeded`);
      }
      const length = Number(argument);
      const result = {};
      const keys = /* @__PURE__ */ new Set();
      let previousKeyStart = -1;
      let previousKeyEnd = -1;
      for (let index = 0; index < length; index += 1) {
        const keyStart = this.#offset;
        const keyInitial = this.#bytes[this.#offset];
        if (keyInitial === void 0) {
          validationError(`${path}{key:${index}}`, "truncated CBOR input");
        }
        if (keyInitial >> 5 !== 3) {
          validationError(`${path}{key:${index}}`, "map keys must be text strings");
        }
        const key = this.#readValue(`${path}{key:${index}}`, depth + 1);
        if (typeof key !== "string") {
          validationError(`${path}{key:${index}}`, "map keys must be text strings");
        }
        const keyEnd = this.#offset;
        if (keys.has(key)) {
          validationError(path, `duplicate map key ${JSON.stringify(key)}`);
        }
        keys.add(key);
        if (previousKeyStart >= 0) {
          const previousLength = previousKeyEnd - previousKeyStart;
          const currentLength = keyEnd - keyStart;
          let ordering = previousLength - currentLength;
          if (ordering === 0) {
            for (let offset = 0; offset < currentLength; offset += 1) {
              const previousByte = this.#bytes[previousKeyStart + offset];
              const currentByte = this.#bytes[keyStart + offset];
              if (previousByte === void 0 || currentByte === void 0) {
                validationError(path, "map key comparison exceeded the input");
              }
              ordering = previousByte - currentByte;
              if (ordering !== 0) {
                break;
              }
            }
          }
          if (ordering >= 0) {
            validationError(path, "map key order is not RFC 8949 deterministic order");
          }
        }
        previousKeyStart = keyStart;
        previousKeyEnd = keyEnd;
        const item = this.#readValue(`${path}.${key}`, depth + 1);
        Object.defineProperty(result, key, {
          configurable: true,
          enumerable: true,
          value: item,
          writable: true
        });
      }
      return result;
    }
    validationError(path, `unsupported CBOR major type ${major}`);
  }
  #readArgument(additional, path) {
    if (additional < 24) {
      return BigInt(additional);
    }
    if (additional > 27) {
      if (additional === 31) {
        validationError(path, "indefinite-length CBOR is unsupported");
      }
      validationError(path, "reserved CBOR additional information is unsupported");
    }
    const width = 1 << additional - 24;
    if (this.#bytes.byteLength - this.#offset < width) {
      validationError(path, "truncated CBOR argument");
    }
    let value = 0n;
    for (let index = 0; index < width; index += 1) {
      value = value << 8n | BigInt(this.#readByte(path));
    }
    const minimum = width === 1 ? 24n : width === 2 ? 0x100n : width === 4 ? 0x10000n : 0x100000000n;
    if (value < minimum) {
      validationError(path, "non-minimal CBOR argument encoding");
    }
    return value;
  }
  #readByte(path) {
    const value = this.#bytes[this.#offset];
    if (value === void 0) {
      validationError(path, "truncated CBOR input");
    }
    this.#offset += 1;
    return value;
  }
};
function decodeCanonicalCbor(bytes, options = {}) {
  if (!(bytes instanceof Uint8Array) || Object.getPrototypeOf(bytes) !== Uint8Array.prototype) {
    validationError("$", "encoded input must be an exact Uint8Array");
  }
  const backing = bytes.buffer;
  if (!(backing instanceof ArrayBuffer) || Object.getPrototypeOf(backing) !== ArrayBuffer.prototype) {
    validationError("$", "encoded input must use an ordinary ArrayBuffer");
  }
  if (bytes.byteOffset !== 0 || bytes.byteLength !== backing.byteLength) {
    validationError("$", "encoded input must cover its full backing buffer");
  }
  const maxBytes = checkedLimit(options.maxBytes, Number.MAX_SAFE_INTEGER, "maxBytes");
  const maxDepth = checkedLimit(options.maxDepth, DEFAULT_MAX_DEPTH, "maxDepth");
  const maxItems = checkedLimit(
    options.maxItems,
    DEFAULT_MAX_DECODED_ITEMS,
    "maxItems"
  );
  if (bytes.byteLength > maxBytes) {
    validationError("$", `encoded size exceeds ${maxBytes} bytes`);
  }
  return new CanonicalCborDecoder(bytes, maxDepth, maxItems).decode();
}
function encodeHex(bytes) {
  let result = "";
  for (const byte of bytes) {
    result += byte.toString(16).padStart(2, "0");
  }
  return result;
}

// packages/protocol-types/src/digest.ts
var DIGEST_PATTERN = /^sha256:[0-9a-f]{64}$/;
function isDigest(value) {
  return typeof value === "string" && DIGEST_PATTERN.test(value);
}
function parseDigest(value, path = "$digest") {
  if (!isDigest(value)) {
    validationError(path, "must be sha256: followed by 64 lowercase hexadecimal characters");
  }
  return value;
}
async function digestBytes(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    validationError("$bytes", "must be a Uint8Array");
  }
  const input = Uint8Array.from(bytes);
  const result = await globalThis.crypto.subtle.digest("SHA-256", input);
  return `sha256:${encodeHex(new Uint8Array(result))}`;
}
async function digestStructuredValue(domain, schemaVersion, normalizedPayload) {
  if (typeof domain !== "string" || domain.length === 0) {
    validationError("$domain", "must be a non-empty string");
  }
  assertUnicodeScalarString(domain, "$domain");
  if (!isCanonicalText(domain)) {
    validationError("$domain", "must be NFC-normalized");
  }
  if (!Number.isSafeInteger(schemaVersion) || schemaVersion < 1) {
    validationError("$schemaVersion", "must be a positive safe integer");
  }
  return digestBytes(
    encodeCanonicalCbor(
      ["circulusd.hash", 1, domain, schemaVersion, normalizedPayload],
      { maxDepth: 72 }
    )
  );
}

// packages/protocol-types/src/types.ts
var EFFECT_SERVICES = [
  "model",
  "workspace",
  "executor",
  "mcp",
  "artifact",
  "external-tool"
];
var REPLAY_POLICIES = ["safe", "idempotency-key", "never", "confirm"];

// packages/protocol-types/src/validation.ts
var MAX_IDENTIFIER_BYTES = 256;
var MAX_OPERATION_BYTES = 256;
var MAX_CHECKPOINT_PAYLOAD_BYTES = 4 * 1048576;
var textEncoder2 = new TextEncoder();
var hasOwn = (record, key) => Object.prototype.hasOwnProperty.call(record, key);
function plainRecord(value, path) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    validationError(path, "must be a plain object");
  }
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) {
    validationError(path, "must be a plain object");
  }
  for (const key of Reflect.ownKeys(value)) {
    if (typeof key !== "string") {
      validationError(path, "symbol keys are unsupported");
    }
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (descriptor === void 0 || !descriptor.enumerable || !("value" in descriptor)) {
      validationError(`${path}.${key}`, "must be an enumerable data property");
    }
  }
  return value;
}
function exactRecord(value, required, optional, path) {
  const record = plainRecord(value, path);
  const allowed = /* @__PURE__ */ new Set([...required, ...optional]);
  for (const key of Object.keys(record)) {
    if (!allowed.has(key)) {
      validationError(`${path}.${key}`, `unknown field ${JSON.stringify(key)}`);
    }
  }
  for (const key of required) {
    if (!hasOwn(record, key)) {
      validationError(`${path}.${key}`, `missing required field ${JSON.stringify(key)}`);
    }
  }
  return record;
}
function nfcString(value, path, options) {
  if (typeof value !== "string") {
    validationError(path, "must be a string");
  }
  assertUnicodeScalarString(value, path);
  if (!isCanonicalText(value)) {
    validationError(path, "must be NFC-normalized");
  }
  if (options.allowEmpty !== true && value.length === 0) {
    validationError(path, "must not be empty");
  }
  if (textEncoder2.encode(value).byteLength > options.maxBytes) {
    validationError(path, `must not exceed ${options.maxBytes} UTF-8 bytes`);
  }
  if (/\p{Cc}/u.test(value)) {
    validationError(path, "must not contain control characters");
  }
  return value;
}
function identifier(value, path) {
  return nfcString(value, path, { maxBytes: MAX_IDENTIFIER_BYTES });
}
function operation(value, path) {
  return nfcString(value, path, { maxBytes: MAX_OPERATION_BYTES });
}
function safeInteger(value, path, minimum) {
  if (!Number.isSafeInteger(value) || typeof value !== "number" || value < minimum) {
    validationError(path, `must be a safe integer greater than or equal to ${minimum}`);
  }
  return value;
}
function exactLiteral(value, expected, path) {
  if (value !== expected) {
    validationError(path, `must be ${JSON.stringify(expected)}`);
  }
  return expected;
}
function oneOf(value, allowed, path) {
  if (typeof value !== "string" || !allowed.includes(value)) {
    validationError(path, `must be one of ${allowed.join(", ")}`);
  }
  return value;
}
var CHECKPOINT_FIELDS = [
  "kind",
  "engineKind",
  "adapterAbiVersion",
  "checkpointSchemaVersion",
  "runtimeRevisionDigest",
  "sessionId",
  "turnId",
  "checkpointSequence",
  "predecessorDigest",
  "payloadEncoding",
  "payloadBytes",
  "payloadDigest"
];
function parseAgentCheckpoint(value) {
  const record = exactRecord(value, CHECKPOINT_FIELDS, [], "$checkpoint");
  if (!(record.payloadBytes instanceof Uint8Array) || Object.getPrototypeOf(record.payloadBytes) !== Uint8Array.prototype) {
    validationError("$checkpoint.payloadBytes", "must be an exact Uint8Array");
  }
  if (record.payloadBytes.byteLength > MAX_CHECKPOINT_PAYLOAD_BYTES) {
    validationError(
      "$checkpoint.payloadBytes",
      `must not exceed ${MAX_CHECKPOINT_PAYLOAD_BYTES} bytes`
    );
  }
  const common = {
    engineKind: oneOf(
      record.engineKind,
      ["low-level", "agent-harness"],
      "$checkpoint.engineKind"
    ),
    adapterAbiVersion: safeInteger(record.adapterAbiVersion, "$checkpoint.adapterAbiVersion", 1),
    checkpointSchemaVersion: safeInteger(
      record.checkpointSchemaVersion,
      "$checkpoint.checkpointSchemaVersion",
      1
    ),
    runtimeRevisionDigest: parseDigest(
      record.runtimeRevisionDigest,
      "$checkpoint.runtimeRevisionDigest"
    ),
    sessionId: identifier(record.sessionId, "$checkpoint.sessionId"),
    turnId: identifier(record.turnId, "$checkpoint.turnId"),
    payloadEncoding: oneOf(
      record.payloadEncoding,
      ["protobuf", "canonical-cbor", "opaque-v1"],
      "$checkpoint.payloadEncoding"
    ),
    payloadBytes: new Uint8Array(record.payloadBytes),
    payloadDigest: parseDigest(record.payloadDigest, "$checkpoint.payloadDigest")
  };
  if (record.kind === "genesis") {
    exactLiteral(record.checkpointSequence, 0, "$checkpoint.checkpointSequence");
    if (record.predecessorDigest !== null) {
      validationError("$checkpoint.predecessorDigest", "must be null for a genesis checkpoint");
    }
    return {
      kind: "genesis",
      ...common,
      checkpointSequence: 0,
      predecessorDigest: null
    };
  }
  if (record.kind === "engine") {
    return {
      kind: "engine",
      ...common,
      checkpointSequence: safeInteger(
        record.checkpointSequence,
        "$checkpoint.checkpointSequence",
        1
      ),
      predecessorDigest: parseDigest(
        record.predecessorDigest,
        "$checkpoint.predecessorDigest"
      )
    };
  }
  validationError("$checkpoint.kind", "must be genesis or engine");
}
async function assertCheckpointPayloadDigest(checkpoint) {
  const actual = await digestBytes(checkpoint.payloadBytes);
  if (actual !== checkpoint.payloadDigest) {
    validationError("$checkpoint.payloadDigest", "does not match payloadBytes");
  }
}
async function validateAgentCheckpoint(value) {
  const checkpoint = parseAgentCheckpoint(value);
  await assertCheckpointPayloadDigest(checkpoint);
  return checkpoint;
}
var EFFECT_REQUIRED_FIELDS = [
  "tenantId",
  "userId",
  "sessionId",
  "turnId",
  "effectId",
  "invocationId",
  "requestDigest",
  "service",
  "operation",
  "replayPolicy"
];
var EFFECT_OPTIONAL_FIELDS = ["parentOperationId", "ordinal"];
function parseEffectService(value, path) {
  return oneOf(value, EFFECT_SERVICES, path);
}
function parseReplayPolicy(value, path) {
  return oneOf(value, REPLAY_POLICIES, path);
}
function compositeFields(record, path) {
  const hasParent = hasOwn(record, "parentOperationId");
  const hasOrdinal = hasOwn(record, "ordinal");
  if (hasParent !== hasOrdinal) {
    validationError(path, "parentOperationId and ordinal must appear together");
  }
  if (!hasParent) {
    return {};
  }
  return {
    parentOperationId: identifier(record.parentOperationId, `${path}.parentOperationId`),
    ordinal: safeInteger(record.ordinal, `${path}.ordinal`, 0)
  };
}
var PERMIT_FIELDS = [
  ...EFFECT_REQUIRED_FIELDS,
  "dispatchAttempt",
  "turnLeaseGeneration",
  "placementGeneration",
  "sandboxGeneration",
  "authorizationGeneration",
  "providerRouteDigest",
  "deadline"
];
function parseAgentError(value, path = "$agentError") {
  const error = exactRecord(value, ["code", "message", "retryable"], ["details"], path);
  if (typeof error.retryable !== "boolean") {
    validationError(`${path}.retryable`, "must be a boolean");
  }
  const parsedError = {
    code: operation(error.code, `${path}.code`),
    message: nfcString(error.message, `${path}.message`, { maxBytes: 4096 }),
    retryable: error.retryable
  };
  return hasOwn(error, "details") ? { ...parsedError, details: normalizeProtocolValue(error.details) } : parsedError;
}
function parseEngineStepResult(value) {
  const preliminary = plainRecord(value, "$engineStepResult");
  switch (preliminary.kind) {
    case "checkpoint": {
      const record = exactRecord(
        preliminary,
        ["kind", "checkpoint"],
        [],
        "$engineStepResult"
      );
      return { kind: "checkpoint", checkpoint: parseAgentCheckpoint(record.checkpoint) };
    }
    case "effect_request": {
      const record = exactRecord(
        preliminary,
        ["kind", "checkpoint", "request"],
        [],
        "$engineStepResult"
      );
      const request = exactRecord(
        record.request,
        ["service", "operation", "replayPolicy", "requestDigest", "payload"],
        EFFECT_OPTIONAL_FIELDS,
        "$engineStepResult.request"
      );
      return {
        kind: "effect_request",
        checkpoint: parseAgentCheckpoint(record.checkpoint),
        request: {
          service: parseEffectService(
            request.service,
            "$engineStepResult.request.service"
          ),
          operation: operation(request.operation, "$engineStepResult.request.operation"),
          replayPolicy: parseReplayPolicy(
            request.replayPolicy,
            "$engineStepResult.request.replayPolicy"
          ),
          requestDigest: parseDigest(
            request.requestDigest,
            "$engineStepResult.request.requestDigest"
          ),
          payload: normalizeProtocolValue(request.payload),
          ...compositeFields(request, "$engineStepResult.request")
        }
      };
    }
    case "turn_complete": {
      const record = exactRecord(
        preliminary,
        ["kind", "checkpoint", "result"],
        [],
        "$engineStepResult"
      );
      return {
        kind: "turn_complete",
        checkpoint: parseAgentCheckpoint(record.checkpoint),
        result: normalizeProtocolValue(record.result)
      };
    }
    case "turn_error": {
      const record = exactRecord(
        preliminary,
        ["kind", "checkpoint", "error"],
        [],
        "$engineStepResult"
      );
      return {
        kind: "turn_error",
        checkpoint: parseAgentCheckpoint(record.checkpoint),
        error: parseAgentError(record.error, "$engineStepResult.error")
      };
    }
    default:
      validationError(
        "$engineStepResult.kind",
        "must be checkpoint, effect_request, turn_complete, or turn_error"
      );
  }
}
async function validateEngineStepResult(value) {
  const result = parseEngineStepResult(value);
  await assertCheckpointPayloadDigest(result.checkpoint);
  return result;
}

// workers/pi-runtime/src/codec.ts
var checkpointPayloadMaxDepth = 64;
function checkpointFailure(error) {
  if (error.message.endsWith("text string must contain valid UTF-8")) return "checkpoint CBOR text is invalid UTF-8";
  if (error.message.endsWith("text string must already be NFC-normalized")) return "checkpoint CBOR text is not NFC";
  return "checkpoint payload is not canonical CBOR";
}
function decodeCanonicalCheckpointPayload(bytes, maxBytes) {
  if (!(bytes instanceof Uint8Array) || Object.getPrototypeOf(bytes) !== Uint8Array.prototype || bytes.byteLength > maxBytes) {
    throw new PiRuntimeError("INVALID_CHECKPOINT", "checkpoint payload exceeds its byte budget");
  }
  try {
    return decodeCanonicalCbor(new Uint8Array(bytes), { maxBytes, maxDepth: checkpointPayloadMaxDepth });
  } catch (error) {
    if (error instanceof ProtocolValidationError) {
      throw new PiRuntimeError("INVALID_CHECKPOINT", checkpointFailure(error), { cause: error });
    }
    throw error;
  }
}

// workers/pi-runtime/src/types.ts
var EFFECT_SERVICE_VALUES = [
  "model",
  "workspace",
  "executor",
  "mcp",
  "artifact",
  "external-tool"
];
var REPLAY_POLICY_VALUES = [
  "safe",
  "idempotency-key",
  "never",
  "confirm"
];

// workers/pi-runtime/src/validation.ts
var textEncoder3 = new TextEncoder();
function validationFailure(code, message, cause) {
  if (code === "CORE_OUTPUT_INVALID" || code === "CORE_EXECUTION_FAILED" || code === "EXTENSION_OUTPUT_INVALID" || code === "EXTENSION_HOOK_FAILED" || code === "EVENT_BUDGET_EXCEEDED" || code === "SETTLEMENT_INVALID" || code === "STEP_TIMEOUT" || code === "TURN_ABORTED") {
    throw new BoundaryFault(code, message, cause === void 0 ? void 0 : { cause });
  }
  throw new PiRuntimeError(code, message, cause === void 0 ? void 0 : { cause });
}
function exactRecord2(value, required, optional, path, code) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    validationFailure(code, `${path} must be a plain object`);
  }
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) {
    validationFailure(code, `${path} must be a plain object`);
  }
  const allowed = /* @__PURE__ */ new Set([...required, ...optional]);
  for (const key of Reflect.ownKeys(value)) {
    if (typeof key !== "string" || !allowed.has(key)) {
      validationFailure(code, `${path} has unknown field ${String(key)}`);
    }
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (descriptor === void 0 || !descriptor.enumerable || !("value" in descriptor)) {
      validationFailure(code, `${path}.${key} must be an enumerable data property`);
    }
  }
  const record = value;
  for (const field of required) {
    if (!Object.prototype.hasOwnProperty.call(record, field)) {
      validationFailure(code, `${path} is missing field ${field}`);
    }
  }
  return record;
}
function boundedIdentifier(value, path, code) {
  if (typeof value !== "string" || value.length === 0 || !isCanonicalText(value) || textEncoder3.encode(value).byteLength > 256 || /\p{Cc}/u.test(value)) {
    validationFailure(code, `${path} must be a non-empty bounded NFC identifier`);
  }
  return value;
}
function boundedErrorText(value, fallback, maximumBytes) {
  const collapsed = value.replace(/\p{Cc}/gu, " ").replace(/\s+/gu, " ").trim();
  let text;
  try {
    text = normalizeCanonicalText(collapsed.slice(0, maximumBytes * 2).toWellFormed());
  } catch {
    return fallback;
  }
  const codePoints2 = Array.from(text);
  let bytes = 0;
  let end = 0;
  while (end < codePoints2.length) {
    const size = textEncoder3.encode(codePoints2[end]).byteLength;
    if (bytes + size > maximumBytes) break;
    bytes += size;
    end += 1;
  }
  let message = codePoints2.slice(0, end).join("").trimEnd();
  while (message.length > 0 && !isCanonicalText(message)) {
    message = Array.from(message).slice(0, -1).join("").trimEnd();
  }
  return message.length === 0 ? fallback : message;
}
var MAX_SETTLEMENT_TEXT_BYTES = 4096;
function boundedSettlementText(value, path, code) {
  if (typeof value !== "string" || value.length > MAX_SETTLEMENT_TEXT_BYTES) {
    validationFailure(code, `${path} must be text of at most ${MAX_SETTLEMENT_TEXT_BYTES} UTF-8 bytes`);
  }
  let text;
  try {
    text = normalizeCanonicalText(assertUnicodeScalarString(value, path), path);
  } catch (error) {
    if (error instanceof ProtocolValidationError) {
      validationFailure(code, `${path} is not canonical text: ${error.message}`, error);
    }
    throw error;
  }
  if (textEncoder3.encode(text).byteLength > MAX_SETTLEMENT_TEXT_BYTES) {
    validationFailure(code, `${path} must be text of at most ${MAX_SETTLEMENT_TEXT_BYTES} UTF-8 bytes`);
  }
  return text;
}
function boundedSafeInteger(value, minimum, path, code) {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < minimum) {
    validationFailure(code, `${path} must be a safe integer >= ${minimum}`);
  }
  return value;
}
function boundedProtocolValue(value, maxBytes, path, code) {
  try {
    const normalized = normalizeProtocolValue(value);
    encodeCanonicalCbor(normalized, { maxBytes });
    return normalized;
  } catch (error) {
    if (error instanceof ProtocolValidationError) {
      validationFailure(code, `${path} is not a bounded protocol value: ${error.message}`, error);
    }
    throw error;
  }
}
function parseEffectRequestDraft(value, maxBytes, path, code) {
  const record = exactRecord2(
    value,
    ["service", "operation", "replayPolicy", "payload"],
    ["parentOperationId", "ordinal"],
    path,
    code
  );
  if (typeof record.service !== "string" || !EFFECT_SERVICE_VALUES.includes(record.service)) {
    validationFailure(code, `${path}.service is unsupported`);
  }
  if (typeof record.replayPolicy !== "string" || !REPLAY_POLICY_VALUES.includes(record.replayPolicy)) {
    validationFailure(code, `${path}.replayPolicy is unsupported`);
  }
  const hasParent = Object.prototype.hasOwnProperty.call(record, "parentOperationId");
  const hasOrdinal = Object.prototype.hasOwnProperty.call(record, "ordinal");
  if (hasParent !== hasOrdinal) {
    validationFailure(code, `${path} must provide parentOperationId and ordinal together`);
  }
  const draft = {
    service: record.service,
    operation: boundedIdentifier(record.operation, `${path}.operation`, code),
    replayPolicy: record.replayPolicy,
    payload: boundedProtocolValue(record.payload, maxBytes, `${path}.payload`, code),
    ...hasParent ? {
      parentOperationId: boundedIdentifier(
        record.parentOperationId,
        `${path}.parentOperationId`,
        code
      ),
      ordinal: boundedSafeInteger(record.ordinal, 0, `${path}.ordinal`, code)
    } : {}
  };
  boundedProtocolValue(draft, maxBytes, path, code);
  return draft;
}
function parseEffectIntent(value, maxBytes, path, code) {
  const record = exactRecord2(
    value,
    ["service", "operation", "replayPolicy", "requestDigest", "payload"],
    ["parentOperationId", "ordinal"],
    path,
    code
  );
  const draft = parseEffectRequestDraft(
    {
      service: record.service,
      operation: record.operation,
      replayPolicy: record.replayPolicy,
      payload: record.payload,
      ...Object.prototype.hasOwnProperty.call(record, "parentOperationId") ? { parentOperationId: record.parentOperationId, ordinal: record.ordinal } : {}
    },
    maxBytes,
    path,
    code
  );
  return {
    ...draft,
    requestDigest: parseDigestForBoundary(record.requestDigest, `${path}.requestDigest`, code)
  };
}
function parseSettlementOutcome(value, maxBytes, path, code) {
  const preliminary = exactRecord2(value, ["kind"], ["result", "code", "message", "retryable", "reason"], path, code);
  switch (preliminary.kind) {
    case "success": {
      const record = exactRecord2(value, ["kind", "result"], [], path, code);
      return {
        kind: "success",
        result: boundedProtocolValue(record.result, maxBytes, `${path}.result`, code)
      };
    }
    case "error": {
      const record = exactRecord2(
        value,
        ["kind", "code", "message", "retryable"],
        [],
        path,
        code
      );
      if (typeof record.retryable !== "boolean") {
        validationFailure(code, `${path}.retryable must be a boolean`);
      }
      return {
        kind: "error",
        code: boundedIdentifier(record.code, `${path}.code`, code),
        message: boundedSettlementText(record.message, `${path}.message`, code),
        retryable: record.retryable
      };
    }
    case "interrupted_unknown":
    case "abandoned": {
      const record = exactRecord2(value, ["kind", "reason"], [], path, code);
      return {
        kind: preliminary.kind,
        reason: boundedSettlementText(record.reason, `${path}.reason`, code)
      };
    }
    default:
      validationFailure(code, `${path}.kind is unsupported`);
  }
}
function parseEngineSettlement(value, maxBytes, path) {
  const record = exactRecord2(
    value,
    ["requestDigest", "outcome"],
    [],
    path,
    "INVALID_CONTEXT"
  );
  let requestDigest;
  try {
    requestDigest = parseDigest(record.requestDigest, `${path}.requestDigest`);
  } catch (error) {
    validationFailure("INVALID_CONTEXT", `${path}.requestDigest is invalid`, error);
  }
  return {
    requestDigest,
    outcome: parseSettlementOutcome(
      record.outcome,
      maxBytes,
      `${path}.outcome`,
      "INVALID_CONTEXT"
    )
  };
}
function frozenProtocolClone(value) {
  const cloned = structuredClone(value);
  const pending = [];
  if (cloned !== null && typeof cloned === "object") pending.push(cloned);
  const visited = /* @__PURE__ */ new WeakSet();
  while (pending.length > 0) {
    const current = pending.pop();
    if (current === void 0 || visited.has(current)) continue;
    visited.add(current);
    if (current instanceof Uint8Array) continue;
    for (const entry of Object.values(current)) {
      if (entry !== null && typeof entry === "object") pending.push(entry);
    }
    Object.freeze(current);
  }
  return cloned;
}
function frozenSignalContext(value) {
  const cloned = {};
  for (const [key, entry] of Object.entries(value)) {
    Object.defineProperty(cloned, key, {
      enumerable: true,
      value: key === "signal" ? entry : frozenProtocolClone(entry)
    });
  }
  return Object.freeze(cloned);
}
function parseDigestForBoundary(value, path, code) {
  try {
    return parseDigest(value, path);
  } catch (error) {
    validationFailure(code, `${path} is invalid`, error);
  }
}

// workers/pi-runtime/src/lifecycle.ts
var PATCHABLE_HOOKS = [
  "beforeModelRequest",
  "afterModelResponse",
  "beforeToolCall",
  "afterToolCall"
];
var REQUEST_PATCH_FIELDS = ["operation", "replayPolicy", "payload"];
var RESULT_PATCH_FIELDS = ["result"];
function throwIfAborted(signal) {
  if (!signal.aborted) return;
  if (signal.reason instanceof BoundaryFault) throw signal.reason;
  throw new BoundaryFault("TURN_ABORTED", "turn was aborted", { cause: signal.reason });
}
var HookDispatcher = class {
  #identity;
  #maxOutputBytes;
  #registrations = [];
  #active = [];
  #sealed = false;
  #initializing = false;
  #initialized = false;
  constructor(identity, maxOutputBytes) {
    this.#identity = identity;
    this.#maxOutputBytes = maxOutputBytes;
  }
  register(registration) {
    if (this.#sealed || this.#initializing || this.#initialized) {
      throw new PiRuntimeError(
        "HOOK_REGISTRY_FROZEN",
        "extension hook registry is frozen once initialization starts"
      );
    }
    const registrationRecord = exactRecord2(
      registration,
      ["manifest", "create"],
      [],
      "extensionRegistration",
      "INVALID_CONFIGURATION"
    );
    if (typeof registrationRecord.create !== "function") {
      throw new PiRuntimeError("INVALID_CONFIGURATION", "extension create must be a factory");
    }
    const manifestRecord = exactRecord2(
      registrationRecord.manifest,
      ["id", "priority", "tools", "patchableFields"],
      ["configuration"],
      "extensionManifest",
      "INVALID_CONFIGURATION"
    );
    boundedProtocolValue(
      registrationRecord.manifest,
      this.#maxOutputBytes,
      "extensionManifest",
      "INVALID_CONFIGURATION"
    );
    const id = boundedIdentifier(
      manifestRecord.id,
      "extensionManifest.id",
      "INVALID_CONFIGURATION"
    );
    if (!/^[a-z0-9][a-z0-9._/-]*$/.test(id)) {
      throw new PiRuntimeError(
        "INVALID_CONFIGURATION",
        "extensionManifest.id must use the canonical lowercase extension-id syntax"
      );
    }
    if (typeof manifestRecord.priority !== "number" || !Number.isSafeInteger(manifestRecord.priority)) {
      throw new PiRuntimeError(
        "INVALID_CONFIGURATION",
        "extensionManifest.priority must be a safe integer"
      );
    }
    if (!Array.isArray(manifestRecord.tools)) {
      throw new PiRuntimeError("INVALID_CONFIGURATION", "extensionManifest.tools must be an array");
    }
    const tools = manifestRecord.tools.map(
      (tool, index) => boundedIdentifier(tool, `extensionManifest.tools[${index}]`, "INVALID_CONFIGURATION")
    );
    if (new Set(tools).size !== tools.length) {
      throw new PiRuntimeError(
        "TOOL_NAME_COLLISION",
        `extension ${id} declares the same tool more than once`
      );
    }
    const patchableRecord = exactRecord2(
      manifestRecord.patchableFields,
      [],
      PATCHABLE_HOOKS,
      "extensionManifest.patchableFields",
      "INVALID_CONFIGURATION"
    );
    const patchableFields = {};
    for (const hook of PATCHABLE_HOOKS) {
      if (!Object.prototype.hasOwnProperty.call(patchableRecord, hook)) continue;
      const fields = patchableRecord[hook];
      if (!Array.isArray(fields)) {
        throw new PiRuntimeError(
          "INVALID_CONFIGURATION",
          `extensionManifest.patchableFields.${hook} must be an array`
        );
      }
      const allowed = hook === "beforeModelRequest" || hook === "beforeToolCall" ? REQUEST_PATCH_FIELDS : RESULT_PATCH_FIELDS;
      const validated = fields.map((field) => {
        if (typeof field !== "string" || !allowed.includes(field)) {
          throw new PiRuntimeError(
            "INVALID_CONFIGURATION",
            `${String(field)} is not patchable by ${hook}`
          );
        }
        return field;
      });
      if (new Set(validated).size !== validated.length) {
        throw new PiRuntimeError(
          "INVALID_CONFIGURATION",
          `extensionManifest.patchableFields.${hook} contains duplicates`
        );
      }
      Object.defineProperty(patchableFields, hook, {
        enumerable: true,
        value: Object.freeze([...validated])
      });
    }
    const configuration = Object.prototype.hasOwnProperty.call(manifestRecord, "configuration") ? boundedProtocolValue(
      manifestRecord.configuration,
      this.#maxOutputBytes,
      "extensionManifest.configuration",
      "INVALID_CONFIGURATION"
    ) : null;
    const manifest = Object.freeze({
      id,
      priority: manifestRecord.priority,
      tools: Object.freeze(tools),
      configuration: frozenProtocolClone(configuration),
      patchableFields: Object.freeze(patchableFields)
    });
    this.#registrations.push({
      manifest,
      create: registrationRecord.create,
      registrationIndex: this.#registrations.length
    });
  }
  seal() {
    this.#sealed = true;
  }
  async initialize(signal = new AbortController().signal) {
    this.seal();
    if (this.#initialized) return;
    if (this.#initializing) {
      throw new PiRuntimeError(
        "INITIALIZATION_FAILED",
        "extension initialization was invoked concurrently"
      );
    }
    this.#initializing = true;
    try {
      const ordered = [...this.#registrations].sort(
        (left, right) => left.manifest.priority !== right.manifest.priority ? left.manifest.priority - right.manifest.priority : left.manifest.id !== right.manifest.id ? left.manifest.id < right.manifest.id ? -1 : 1 : left.registrationIndex - right.registrationIndex
      );
      const toolOwners = /* @__PURE__ */ new Map();
      for (const registration of ordered) {
        for (const tool of registration.manifest.tools) {
          const existing = toolOwners.get(tool);
          if (existing !== void 0) {
            throw new PiRuntimeError(
              "TOOL_NAME_COLLISION",
              `tool ${tool} is declared by both ${existing} and ${registration.manifest.id}`
            );
          }
          toolOwners.set(tool, registration.manifest.id);
        }
      }
      const active = ordered.map((registration) => {
        throwIfAborted(signal);
        return {
          manifest: registration.manifest,
          instance: registration.create(),
          registrationIndex: registration.registrationIndex
        };
      });
      for (const extension of active) {
        throwIfAborted(signal);
        const result = await extension.instance.initialize?.(
          frozenSignalContext({
            sessionId: this.#identity.sessionId,
            runtimeRevisionDigest: this.#identity.runtimeRevisionDigest,
            extensionId: extension.manifest.id,
            configuration: extension.manifest.configuration ?? null,
            signal
          })
        );
        throwIfAborted(signal);
        if (result !== void 0) {
          throw new PiRuntimeError(
            "INITIALIZATION_FAILED",
            `extension ${extension.manifest.id} initialize returned data from a void hook`
          );
        }
      }
      for (const extension of active) {
        throwIfAborted(signal);
        const result = await extension.instance.beforeAgentStart?.(
          frozenSignalContext({
            sessionId: this.#identity.sessionId,
            runtimeRevisionDigest: this.#identity.runtimeRevisionDigest,
            signal
          })
        );
        throwIfAborted(signal);
        if (result !== void 0) {
          throw new PiRuntimeError(
            "INITIALIZATION_FAILED",
            `extension ${extension.manifest.id} beforeAgentStart returned data from a void hook`
          );
        }
      }
      this.#active = Object.freeze(active);
      this.#initialized = true;
    } catch (error) {
      if (error instanceof PiRuntimeError) throw error;
      throw new PiRuntimeError("INITIALIZATION_FAILED", "extension initialization failed", {
        cause: error
      });
    } finally {
      this.#initializing = false;
    }
  }
  async beforeTurn(turnId, input, signal) {
    await this.#runVoidHook("beforeTurn", { sessionId: this.#identity.sessionId, turnId, input, signal });
  }
  async beforeModelRequest(turnId, request, signal) {
    return this.#patchRequest("beforeModelRequest", turnId, request, signal);
  }
  async afterModelResponse(turnId, request, result, signal) {
    return this.#patchResult("afterModelResponse", turnId, request, result, signal);
  }
  async beforeToolCall(turnId, request, signal) {
    return this.#patchRequest("beforeToolCall", turnId, request, signal);
  }
  async afterToolCall(turnId, request, result, signal) {
    return this.#patchResult("afterToolCall", turnId, request, result, signal);
  }
  async afterTurn(turnId, result, signal) {
    await this.#runVoidHook("afterTurn", { sessionId: this.#identity.sessionId, turnId, result, signal });
  }
  async #runVoidHook(hook, event) {
    for (const extension of this.#active) {
      throwIfAborted(event.signal);
      const callback = extension.instance[hook];
      if (callback === void 0) continue;
      try {
        const result = await callback.call(extension.instance, frozenSignalContext(event));
        throwIfAborted(event.signal);
        if (result !== void 0) {
          throw new BoundaryFault(
            "EXTENSION_OUTPUT_INVALID",
            `extension ${extension.manifest.id} returned data from void hook ${hook}`
          );
        }
      } catch (error) {
        throwIfAborted(event.signal);
        if (error instanceof BoundaryFault) throw error;
        throw new BoundaryFault(
          "EXTENSION_HOOK_FAILED",
          `extension ${extension.manifest.id} failed in ${hook}`,
          { cause: error }
        );
      }
    }
  }
  async #patchRequest(hook, turnId, initial, signal) {
    let request = frozenProtocolClone(initial);
    for (const extension of this.#active) {
      throwIfAborted(signal);
      const callback = extension.instance[hook];
      if (callback === void 0) continue;
      let output;
      try {
        output = await callback.call(
          extension.instance,
          frozenSignalContext({
            sessionId: this.#identity.sessionId,
            turnId,
            request,
            signal
          })
        );
      } catch (error) {
        throwIfAborted(signal);
        throw new BoundaryFault(
          "EXTENSION_HOOK_FAILED",
          `extension ${extension.manifest.id} failed in ${hook}`,
          { cause: error }
        );
      }
      throwIfAborted(signal);
      if (output === void 0) continue;
      const patch = exactRecord2(
        output,
        [],
        REQUEST_PATCH_FIELDS,
        `${extension.manifest.id}.${hook}.patch`,
        "EXTENSION_OUTPUT_INVALID"
      );
      boundedProtocolValue(
        patch,
        this.#maxOutputBytes,
        `${extension.manifest.id}.${hook}.patch`,
        "EXTENSION_OUTPUT_INVALID"
      );
      const allowed = new Set(extension.manifest.patchableFields[hook] ?? []);
      for (const field of Object.keys(patch)) {
        if (!allowed.has(field)) {
          throw new BoundaryFault(
            "EXTENSION_OUTPUT_INVALID",
            `extension ${extension.manifest.id} cannot patch ${field} in ${hook}`
          );
        }
      }
      request = frozenProtocolClone({
        ...request,
        ...Object.prototype.hasOwnProperty.call(patch, "operation") ? {
          operation: boundedIdentifier(
            patch.operation,
            `${extension.manifest.id}.${hook}.patch.operation`,
            "EXTENSION_OUTPUT_INVALID"
          )
        } : {},
        ...Object.prototype.hasOwnProperty.call(patch, "replayPolicy") ? { replayPolicy: patch.replayPolicy } : {},
        ...Object.prototype.hasOwnProperty.call(patch, "payload") ? {
          payload: boundedProtocolValue(
            patch.payload,
            this.#maxOutputBytes,
            `${extension.manifest.id}.${hook}.patch.payload`,
            "EXTENSION_OUTPUT_INVALID"
          )
        } : {}
      });
    }
    return request;
  }
  async #patchResult(hook, turnId, request, initial, signal) {
    let result = frozenProtocolClone(initial);
    for (const extension of this.#active) {
      throwIfAborted(signal);
      const callback = extension.instance[hook];
      if (callback === void 0) continue;
      let output;
      try {
        output = await callback.call(
          extension.instance,
          frozenSignalContext({
            sessionId: this.#identity.sessionId,
            turnId,
            request,
            result,
            signal
          })
        );
      } catch (error) {
        throwIfAborted(signal);
        throw new BoundaryFault(
          "EXTENSION_HOOK_FAILED",
          `extension ${extension.manifest.id} failed in ${hook}`,
          { cause: error }
        );
      }
      throwIfAborted(signal);
      if (output === void 0) continue;
      const patch = exactRecord2(
        output,
        [],
        RESULT_PATCH_FIELDS,
        `${extension.manifest.id}.${hook}.patch`,
        "EXTENSION_OUTPUT_INVALID"
      );
      boundedProtocolValue(
        patch,
        this.#maxOutputBytes,
        `${extension.manifest.id}.${hook}.patch`,
        "EXTENSION_OUTPUT_INVALID"
      );
      const allowed = new Set(extension.manifest.patchableFields[hook] ?? []);
      for (const field of Object.keys(patch)) {
        if (!allowed.has(field)) {
          throw new BoundaryFault(
            "EXTENSION_OUTPUT_INVALID",
            `extension ${extension.manifest.id} cannot patch ${field} in ${hook}`
          );
        }
      }
      if (Object.prototype.hasOwnProperty.call(patch, "result")) {
        result = boundedProtocolValue(
          patch.result,
          this.#maxOutputBytes,
          `${extension.manifest.id}.${hook}.patch.result`,
          "EXTENSION_OUTPUT_INVALID"
        );
      }
    }
    return result;
  }
};

// workers/pi-runtime/src/engine.ts
var CHECKPOINT_STATE_VERSION = 1;
var CHECKPOINT_DIGEST_DOMAIN = "circulusd.session.agent-checkpoint";
var EFFECT_REQUEST_DIGEST_DOMAIN = "circulusd.session.effect-request";
var TOOL_BATCH_DIGEST_DOMAIN = "circulusd.session.tool-batch";
var DIGEST_SCHEMA_VERSION = 1;
var TERMINAL_HEADROOM_CODE = "EXTENSION_OUTPUT_INVALID";
var MAX_FAULT_MESSAGE_BYTES = 1024;
var DEFAULT_ENGINE_BUDGETS = Object.freeze({
  maxStepInputBytes: 5 * 1048576,
  maxCoreOutputBytes: 1048576,
  maxExtensionOutputBytes: 262144,
  maxCheckpointBytes: 1048576,
  maxAssistantDeltaBytes: 65536,
  maxEventsPerStep: 256,
  maxPendingToolCalls: 64,
  maxWallClockMs: 3e4
});
var SystemEngineClock = class {
  now() {
    return performance.now();
  }
  setTimeout(callback, delayMs) {
    return globalThis.setTimeout(callback, delayMs);
  }
  clearTimeout(handle) {
    globalThis.clearTimeout(handle);
  }
};
function parseBudgets(value) {
  const record = value === void 0 ? {} : exactRecord2(
    value,
    [],
    Object.keys(DEFAULT_ENGINE_BUDGETS),
    "options.budgets",
    "INVALID_CONFIGURATION"
  );
  const resolved = { ...DEFAULT_ENGINE_BUDGETS, ...record };
  for (const [name, budget] of Object.entries(resolved)) {
    if (typeof budget !== "number" || !Number.isSafeInteger(budget) || budget < 1) {
      throw new PiRuntimeError(
        "INVALID_CONFIGURATION",
        `options.budgets.${name} must be a positive safe integer`
      );
    }
  }
  return Object.freeze({
    maxStepInputBytes: Number(resolved.maxStepInputBytes),
    maxCoreOutputBytes: Number(resolved.maxCoreOutputBytes),
    maxExtensionOutputBytes: Number(resolved.maxExtensionOutputBytes),
    maxCheckpointBytes: Number(resolved.maxCheckpointBytes),
    maxAssistantDeltaBytes: Number(resolved.maxAssistantDeltaBytes),
    maxEventsPerStep: Number(resolved.maxEventsPerStep),
    maxPendingToolCalls: Number(resolved.maxPendingToolCalls),
    maxWallClockMs: Number(resolved.maxWallClockMs)
  });
}
function parseIdentity(value) {
  const record = exactRecord2(
    value,
    ["sessionId", "runtimeRevisionDigest", "adapterAbiVersion", "checkpointSchemaVersion"],
    [],
    "identity",
    "INVALID_CONFIGURATION"
  );
  return Object.freeze({
    sessionId: boundedIdentifier(record.sessionId, "identity.sessionId", "INVALID_CONFIGURATION"),
    runtimeRevisionDigest: parseDigestForBoundary(
      record.runtimeRevisionDigest,
      "identity.runtimeRevisionDigest",
      "INVALID_CONFIGURATION"
    ),
    adapterAbiVersion: boundedSafeInteger(
      record.adapterAbiVersion,
      1,
      "identity.adapterAbiVersion",
      "INVALID_CONFIGURATION"
    ),
    checkpointSchemaVersion: boundedSafeInteger(
      record.checkpointSchemaVersion,
      1,
      "identity.checkpointSchemaVersion",
      "INVALID_CONFIGURATION"
    )
  });
}
function parseAdapterState(value, budgets, codec) {
  const record = exactRecord2(
    value,
    [
      "version",
      "status",
      "coreState",
      "turnInput",
      "beforeTurnCompleted",
      "awaiting",
      "pendingTools",
      "completedTools",
      "terminalCode"
    ],
    [],
    "checkpoint.state",
    "INVALID_CHECKPOINT"
  );
  if (record.version !== CHECKPOINT_STATE_VERSION) {
    throw new PiRuntimeError("INVALID_CHECKPOINT", "checkpoint state version is unsupported");
  }
  if (record.status !== "ready" && record.status !== "waiting_effect" && record.status !== "terminal") {
    throw new PiRuntimeError("INVALID_CHECKPOINT", "checkpoint state status is unsupported");
  }
  if (typeof record.beforeTurnCompleted !== "boolean") {
    throw new PiRuntimeError(
      "INVALID_CHECKPOINT",
      "checkpoint beforeTurnCompleted must be a boolean"
    );
  }
  const coreState = boundedProtocolValue(
    record.coreState,
    budgets.maxCheckpointBytes,
    "checkpoint.state.coreState",
    "INVALID_CHECKPOINT"
  );
  const turnInput = record.turnInput === null ? null : boundedProtocolValue(
    record.turnInput,
    budgets.maxCheckpointBytes,
    "checkpoint.state.turnInput",
    "INVALID_CHECKPOINT"
  );
  let awaiting = null;
  if (record.awaiting !== null) {
    const awaitingRecord = exactRecord2(
      record.awaiting,
      ["kind", "request"],
      [],
      "checkpoint.state.awaiting",
      "INVALID_CHECKPOINT"
    );
    const request = parseEffectIntent(
      awaitingRecord.request,
      budgets.maxCheckpointBytes,
      "checkpoint.state.awaiting.request",
      "INVALID_CHECKPOINT"
    );
    if (awaitingRecord.kind === "model_compact" && codec !== void 0 && request.service === "model") {
      awaiting = {
        kind: "model",
        request: parseEffectIntent(
          { ...request, payload: codec.expand(coreState, request.payload) },
          budgets.maxCheckpointBytes,
          "checkpoint.state.awaiting.request",
          "INVALID_CHECKPOINT"
        )
      };
    } else if (awaitingRecord.kind === "model" || awaitingRecord.kind === "tool") {
      awaiting = { kind: awaitingRecord.kind, request };
    } else {
      throw new PiRuntimeError("INVALID_CHECKPOINT", "checkpoint awaiting kind is unsupported");
    }
  }
  if (!Array.isArray(record.pendingTools) || !Array.isArray(record.completedTools)) {
    throw new PiRuntimeError(
      "INVALID_CHECKPOINT",
      "checkpoint pendingTools and completedTools must be arrays"
    );
  }
  if (record.pendingTools.length > budgets.maxPendingToolCalls || record.completedTools.length > budgets.maxPendingToolCalls) {
    throw new PiRuntimeError("INVALID_CHECKPOINT", "checkpoint tool queue exceeds its budget");
  }
  const pendingTools = record.pendingTools.map(
    (request, index) => parseEffectRequestDraft(
      request,
      budgets.maxCheckpointBytes,
      `checkpoint.state.pendingTools[${index}]`,
      "INVALID_CHECKPOINT"
    )
  );
  const completedTools = record.completedTools.map((entry, index) => {
    const completedRecord = exactRecord2(
      entry,
      ["request", "settlement"],
      [],
      `checkpoint.state.completedTools[${index}]`,
      "INVALID_CHECKPOINT"
    );
    return {
      request: parseEffectIntent(
        completedRecord.request,
        budgets.maxCheckpointBytes,
        `checkpoint.state.completedTools[${index}].request`,
        "INVALID_CHECKPOINT"
      ),
      settlement: parseSettlementOutcome(
        completedRecord.settlement,
        budgets.maxCheckpointBytes,
        `checkpoint.state.completedTools[${index}].settlement`,
        "INVALID_CHECKPOINT"
      )
    };
  });
  const terminalCode = record.terminalCode === null ? null : boundedIdentifier(
    record.terminalCode,
    "checkpoint.state.terminalCode",
    "INVALID_CHECKPOINT"
  );
  if (record.status === "ready") {
    if (awaiting !== null || pendingTools.length !== 0 || completedTools.length !== 0 || terminalCode !== null) {
      throw new PiRuntimeError("INVALID_CHECKPOINT", "ready checkpoint contains pending state");
    }
    if (turnInput === null !== record.beforeTurnCompleted) {
      throw new PiRuntimeError(
        "INVALID_CHECKPOINT",
        "ready checkpoint turn input and lifecycle position disagree"
      );
    }
  } else if (record.status === "waiting_effect") {
    if (awaiting === null || turnInput !== null || !record.beforeTurnCompleted || terminalCode !== null || awaiting.kind === "model" && (pendingTools.length !== 0 || completedTools.length !== 0)) {
      throw new PiRuntimeError("INVALID_CHECKPOINT", "waiting checkpoint invariants are invalid");
    }
  } else if (awaiting !== null || turnInput !== null || pendingTools.length !== 0 || completedTools.length !== 0 || terminalCode === null || !record.beforeTurnCompleted) {
    throw new PiRuntimeError("INVALID_CHECKPOINT", "terminal checkpoint invariants are invalid");
  }
  const state = {
    version: CHECKPOINT_STATE_VERSION,
    status: record.status,
    coreState,
    turnInput,
    beforeTurnCompleted: record.beforeTurnCompleted,
    awaiting,
    pendingTools,
    completedTools,
    terminalCode
  };
  boundedProtocolValue(
    value,
    budgets.maxCheckpointBytes,
    "checkpoint.state",
    "INVALID_CHECKPOINT"
  );
  return state;
}
function canCompactModelEnvelope(value, error) {
  if (!(error.cause instanceof ProtocolValidationError)) return false;
  try {
    normalizeProtocolValue(value);
    return true;
  } catch {
    return false;
  }
}
function parseCoreTransition(value, budgets, codec) {
  const preliminary = exactRecord2(
    value,
    ["kind", "state"],
    ["assistantDeltas", "request", "requests", "result", "error"],
    "core.output",
    "CORE_OUTPUT_INVALID"
  );
  const checkSize = (output) => boundedProtocolValue(output, budgets.maxCoreOutputBytes, "core.output", "CORE_OUTPUT_INVALID");
  let overflow;
  try {
    checkSize(value);
  } catch (error) {
    if (preliminary.kind !== "model_request" || codec === void 0 || !(error instanceof BoundaryFault) || !canCompactModelEnvelope(value, error)) throw error;
    overflow = error;
  }
  const state = boundedProtocolValue(
    preliminary.state,
    budgets.maxCoreOutputBytes,
    "core.output.state",
    "CORE_OUTPUT_INVALID"
  );
  let assistantDeltas;
  if (Object.prototype.hasOwnProperty.call(preliminary, "assistantDeltas")) {
    if (!Array.isArray(preliminary.assistantDeltas)) {
      throw new BoundaryFault("CORE_OUTPUT_INVALID", "core.output.assistantDeltas must be an array");
    }
    if (preliminary.assistantDeltas.length + 1 > budgets.maxEventsPerStep) {
      throw new BoundaryFault(
        "EVENT_BUDGET_EXCEEDED",
        `core output exceeds ${budgets.maxEventsPerStep} events in one bounded step`
      );
    }
    assistantDeltas = preliminary.assistantDeltas.map(
      (delta, index) => boundedProtocolValue(
        delta,
        budgets.maxAssistantDeltaBytes,
        `core.output.assistantDeltas[${index}]`,
        "CORE_OUTPUT_INVALID"
      )
    );
  }
  const common = assistantDeltas === void 0 ? { state } : { state, assistantDeltas };
  switch (preliminary.kind) {
    case "checkpoint_only": {
      exactRecord2(value, ["kind", "state"], ["assistantDeltas"], "core.output", "CORE_OUTPUT_INVALID");
      return { kind: "checkpoint_only", ...common };
    }
    case "model_request": {
      const record = exactRecord2(
        value,
        ["kind", "state", "request"],
        ["assistantDeltas"],
        "core.output",
        "CORE_OUTPUT_INVALID"
      );
      const request = parseEffectRequestDraft(
        record.request,
        budgets.maxCoreOutputBytes,
        "core.output.request",
        "CORE_OUTPUT_INVALID"
      );
      if (request.service !== "model") {
        throw new BoundaryFault("CORE_OUTPUT_INVALID", "model_request must target model service");
      }
      if (overflow !== void 0) {
        const payload = codec?.compact(state, request.payload);
        if (payload === void 0) throw overflow;
        checkSize({ ...preliminary, request: { ...request, payload } });
      }
      return { kind: "model_request", ...common, request };
    }
    case "tool_requests": {
      const record = exactRecord2(
        value,
        ["kind", "state", "requests"],
        ["assistantDeltas"],
        "core.output",
        "CORE_OUTPUT_INVALID"
      );
      if (!Array.isArray(record.requests) || record.requests.length === 0 || record.requests.length > budgets.maxPendingToolCalls) {
        throw new BoundaryFault(
          "CORE_OUTPUT_INVALID",
          `tool_requests must contain 1..${budgets.maxPendingToolCalls} requests`
        );
      }
      const requests = record.requests.map((request, index) => {
        const parsed = parseEffectRequestDraft(
          request,
          budgets.maxCoreOutputBytes,
          `core.output.requests[${index}]`,
          "CORE_OUTPUT_INVALID"
        );
        if (parsed.service === "model") {
          throw new BoundaryFault("CORE_OUTPUT_INVALID", "tool_requests cannot target model service");
        }
        return parsed;
      });
      return { kind: "tool_requests", ...common, requests };
    }
    case "turn_complete": {
      const record = exactRecord2(
        value,
        ["kind", "state", "result"],
        ["assistantDeltas"],
        "core.output",
        "CORE_OUTPUT_INVALID"
      );
      return {
        kind: "turn_complete",
        ...common,
        result: boundedProtocolValue(
          record.result,
          budgets.maxCoreOutputBytes,
          "core.output.result",
          "CORE_OUTPUT_INVALID"
        )
      };
    }
    case "turn_error": {
      const record = exactRecord2(
        value,
        ["kind", "state", "error"],
        ["assistantDeltas"],
        "core.output",
        "CORE_OUTPUT_INVALID"
      );
      const errorRecord = exactRecord2(
        record.error,
        ["code", "message", "retryable"],
        ["details"],
        "core.output.error",
        "CORE_OUTPUT_INVALID"
      );
      if (typeof errorRecord.retryable !== "boolean") {
        throw new BoundaryFault("CORE_OUTPUT_INVALID", "core.output.error.retryable must be boolean");
      }
      const error = {
        code: boundedIdentifier(errorRecord.code, "core.output.error.code", "CORE_OUTPUT_INVALID"),
        message: boundedIdentifier(
          errorRecord.message,
          "core.output.error.message",
          "CORE_OUTPUT_INVALID"
        ),
        retryable: errorRecord.retryable,
        ...Object.prototype.hasOwnProperty.call(errorRecord, "details") ? {
          details: boundedProtocolValue(
            errorRecord.details,
            budgets.maxCoreOutputBytes,
            "core.output.error.details",
            "CORE_OUTPUT_INVALID"
          )
        } : {}
      };
      return { kind: "turn_error", ...common, error };
    }
    default:
      throw new BoundaryFault("CORE_OUTPUT_INVALID", "core.output.kind is unsupported");
  }
}
function settlementRequestDigest(value) {
  const record = exactRecord2(
    value,
    ["requestDigest", "outcome"],
    [],
    "stepContext.settlement",
    "INVALID_CONTEXT"
  );
  return parseDigestForBoundary(
    record.requestDigest,
    "stepContext.settlement.requestDigest",
    "INVALID_CONTEXT"
  );
}
var LowLevelPiAgentEngine = class {
  #identity;
  #budgets;
  #clock;
  #coreFactory;
  #coreFactoryContext;
  #hooks;
  #initialization = null;
  #cancelInitialization = null;
  #activeStep = null;
  #validatingTurnId = null;
  #abortPending = false;
  #stepClaimed = false;
  #poisoned = false;
  constructor(identity, coreFactory, options = {}) {
    this.#identity = parseIdentity(identity);
    this.#budgets = parseBudgets(options.budgets);
    boundedProtocolValue(
      this.#terminalState(null, TERMINAL_HEADROOM_CODE),
      this.#budgets.maxCheckpointBytes,
      "options.budgets.maxCheckpointBytes",
      "INVALID_CONFIGURATION"
    );
    this.#clock = options.clock ?? new SystemEngineClock();
    if (typeof this.#clock.now !== "function" || typeof this.#clock.setTimeout !== "function" || typeof this.#clock.clearTimeout !== "function") {
      throw new PiRuntimeError("INVALID_CONFIGURATION", "engine clock is invalid");
    }
    if (typeof coreFactory !== "function") {
      throw new PiRuntimeError("INVALID_CONFIGURATION", "AgentCore factory is required");
    }
    this.#coreFactory = coreFactory;
    this.#coreFactoryContext = frozenProtocolClone({
      sessionId: this.#identity.sessionId,
      runtimeRevisionDigest: this.#identity.runtimeRevisionDigest,
      adapterAbiVersion: this.#identity.adapterAbiVersion,
      checkpointSchemaVersion: this.#identity.checkpointSchemaVersion
    });
    this.#hooks = new HookDispatcher(this.#identity, this.#budgets.maxExtensionOutputBytes);
    const extensions = options.extensions;
    if (extensions !== void 0) {
      if (!Array.isArray(extensions)) {
        throw new PiRuntimeError("INVALID_CONFIGURATION", "options.extensions must be an array");
      }
      for (let index = 0; index < extensions.length; index++) {
        const entry = Object.getOwnPropertyDescriptor(extensions, index);
        if (entry === void 0 || !("value" in entry)) {
          throw new PiRuntimeError("INVALID_CONFIGURATION", `options.extensions[${index}] must be a data element`);
        }
        this.#hooks.register(entry.value);
      }
    }
  }
  registerExtension(registration) {
    this.#hooks.register(registration);
  }
  initialize() {
    if (this.#initialization === null) {
      this.#hooks.seal();
      const controller = new AbortController();
      const stopped = Promise.withResolvers();
      const stop = (message) => {
        stopped.reject(new PiRuntimeError("INITIALIZATION_FAILED", message));
        controller.abort();
      };
      this.#cancelInitialization = () => stop("extension initialization was interrupted");
      const timeoutHandle = this.#clock.setTimeout(
        () => stop(`extension initialization exceeded ${this.#budgets.maxWallClockMs}ms`),
        this.#budgets.maxWallClockMs
      );
      this.#initialization = Promise.race([
        Promise.resolve().then(() => this.#hooks.initialize(controller.signal)),
        stopped.promise
      ]).finally(() => {
        this.#cancelInitialization = null;
        this.#clock.clearTimeout(timeoutHandle);
      });
    }
    return this.#initialization;
  }
  async createGenesisCheckpoint(input) {
    const record = exactRecord2(
      input,
      ["turnId", "input", "initialCoreState"],
      [],
      "genesis",
      "INVALID_CONTEXT"
    );
    const turnId = boundedIdentifier(record.turnId, "genesis.turnId", "INVALID_CONTEXT");
    const state = parseAdapterState(
      {
        version: CHECKPOINT_STATE_VERSION,
        status: "ready",
        coreState: boundedProtocolValue(
          record.initialCoreState,
          this.#budgets.maxCheckpointBytes,
          "genesis.initialCoreState",
          "INVALID_CONTEXT"
        ),
        turnInput: boundedProtocolValue(
          record.input,
          this.#budgets.maxCheckpointBytes,
          "genesis.input",
          "INVALID_CONTEXT"
        ),
        beforeTurnCompleted: false,
        awaiting: null,
        pendingTools: [],
        completedTools: [],
        terminalCode: null
      },
      this.#budgets
    );
    this.#requireTerminalHeadroom(state);
    const payloadBytes = encodeCanonicalCbor(state, {
      maxBytes: this.#budgets.maxCheckpointBytes
    });
    const checkpoint = {
      kind: "genesis",
      engineKind: "low-level",
      adapterAbiVersion: this.#identity.adapterAbiVersion,
      checkpointSchemaVersion: this.#identity.checkpointSchemaVersion,
      runtimeRevisionDigest: this.#identity.runtimeRevisionDigest,
      sessionId: this.#identity.sessionId,
      turnId,
      checkpointSequence: 0,
      predecessorDigest: null,
      payloadEncoding: "canonical-cbor",
      payloadBytes,
      payloadDigest: await digestBytes(payloadBytes)
    };
    return validateAgentCheckpoint(checkpoint);
  }
  async step(context) {
    if (this.#poisoned) {
      throw new PiRuntimeError(
        "ENGINE_POISONED",
        "engine must be reconstructed after an interrupted bounded step"
      );
    }
    if (this.#stepClaimed) {
      throw new PiRuntimeError("STEP_IN_PROGRESS", "a bounded step is already in progress");
    }
    this.#stepClaimed = true;
    this.#hooks.seal();
    try {
      const contextRecord = exactRecord2(
        context,
        ["authority", "checkpoint"],
        ["settlement", "emitDelta"],
        "stepContext",
        "INVALID_CONTEXT"
      );
      if (!(contextRecord.authority instanceof OpaqueTurnAuthority) || !contextRecord.authority.isPresent()) {
        throw new PiRuntimeError("INVALID_CONTEXT", "stepContext.authority must be opaque");
      }
      if (Object.prototype.hasOwnProperty.call(contextRecord, "emitDelta") && typeof contextRecord.emitDelta !== "function") {
        throw new PiRuntimeError("INVALID_CONTEXT", "stepContext.emitDelta must be a function");
      }
      let checkpoint;
      try {
        checkpoint = parseAgentCheckpoint(contextRecord.checkpoint);
        this.#validatingTurnId = checkpoint.turnId;
        await assertCheckpointPayloadDigest(checkpoint);
      } catch (error) {
        if (error instanceof ProtocolValidationError) {
          throw new PiRuntimeError("INVALID_CHECKPOINT", `checkpoint is invalid: ${error.message}`, {
            cause: error
          });
        }
        throw error;
      }
      if (checkpoint.engineKind !== "low-level" || checkpoint.sessionId !== this.#identity.sessionId || checkpoint.runtimeRevisionDigest !== this.#identity.runtimeRevisionDigest || checkpoint.adapterAbiVersion !== this.#identity.adapterAbiVersion || checkpoint.checkpointSchemaVersion !== this.#identity.checkpointSchemaVersion || checkpoint.payloadEncoding !== "canonical-cbor") {
        throw new PiRuntimeError(
          "CHECKPOINT_IDENTITY_MISMATCH",
          "checkpoint does not belong to this exact runtime identity"
        );
      }
      const state = parseAdapterState(
        decodeCanonicalCheckpointPayload(
          checkpoint.payloadBytes,
          this.#budgets.maxCheckpointBytes
        ),
        this.#budgets,
        this.#coreFactory.modelPayloadCodec
      );
      if (state.status === "terminal") {
        throw new PiRuntimeError("ENGINE_TERMINAL", "checkpoint is already terminal");
      }
      if (state.awaiting?.kind === "model" && this.#coreFactory.modelPayloadCodec !== void 0) {
        const request = state.awaiting.request;
        if ((await this.#intent(request)).requestDigest !== request.requestDigest) {
          throw new PiRuntimeError("INVALID_CHECKPOINT", "model request digest does not match its payload");
        }
      }
      const hasSettlement = Object.prototype.hasOwnProperty.call(contextRecord, "settlement");
      if (state.status === "waiting_effect" && !hasSettlement) {
        throw new PiRuntimeError(
          "SETTLEMENT_REQUIRED",
          "the pending external effect must settle before the next engine step"
        );
      }
      let settlement = null;
      let settlementFault = null;
      if (hasSettlement && state.awaiting !== null) {
        const requestDigest = settlementRequestDigest(contextRecord.settlement);
        if (requestDigest !== state.awaiting.request.requestDigest) {
          throw new PiRuntimeError(
            "SETTLEMENT_MISMATCH",
            "settlement requestDigest does not match the checkpointed external effect"
          );
        }
        try {
          settlement = this.#prepareSettlement(state, contextRecord.settlement);
          boundedProtocolValue(
            { checkpoint, settlement },
            this.#budgets.maxStepInputBytes,
            "stepContext",
            "INVALID_CONTEXT"
          );
        } catch (error) {
          if (!(error instanceof ProtocolValidationError) && !(error instanceof PiRuntimeError && error.code === "INVALID_CONTEXT")) {
            throw error;
          }
          settlement = null;
          settlementFault = new BoundaryFault(
            "SETTLEMENT_INVALID",
            "the settlement of the pending external effect cannot be ingested",
            { cause: error }
          );
        }
      } else {
        settlement = hasSettlement ? this.#prepareSettlement(state, contextRecord.settlement) : null;
        boundedProtocolValue(
          { checkpoint, settlement },
          this.#budgets.maxStepInputBytes,
          "stepContext",
          "INVALID_CONTEXT"
        );
      }
      if (state.status !== "waiting_effect" && settlement !== null) {
        throw new PiRuntimeError(
          "UNEXPECTED_SETTLEMENT",
          "checkpoint has no external effect settlement to consume"
        );
      }
      let core;
      try {
        core = this.#coreFactory(this.#coreFactoryContext);
      } catch (error) {
        throw new PiRuntimeError(
          "INVALID_CONFIGURATION",
          "AgentCore factory failed while reconstructing a bounded step",
          { cause: error }
        );
      }
      if (core === null || typeof core !== "object" || typeof core.advance !== "function") {
        throw new PiRuntimeError("INVALID_CONFIGURATION", "AgentCore factory returned an invalid core");
      }
      const controller = new AbortController();
      const activeStep = {
        turnId: checkpoint.turnId,
        controller,
        core,
        interruptPromise: null
      };
      this.#activeStep = activeStep;
      const startedAt = this.#clock.now();
      const abortSignal = Promise.withResolvers();
      void abortSignal.promise.catch(() => void 0);
      const onAbort = () => {
        const reason = controller.signal.reason;
        abortSignal.reject(
          reason instanceof BoundaryFault ? reason : new BoundaryFault("TURN_ABORTED", "bounded engine step was aborted")
        );
      };
      controller.signal.addEventListener("abort", onAbort, { once: true });
      const timeoutHandle = this.#clock.setTimeout(() => {
        controller.abort(
          new BoundaryFault(
            "STEP_TIMEOUT",
            `bounded engine step exceeded ${this.#budgets.maxWallClockMs}ms`
          )
        );
        void this.#interruptActiveStep(activeStep);
      }, this.#budgets.maxWallClockMs);
      try {
        if (settlementFault !== null) throw settlementFault;
        if (this.#abortPending) {
          controller.abort(
            new BoundaryFault("TURN_ABORTED", `turn ${checkpoint.turnId} was aborted`)
          );
          void this.#interruptActiveStep(activeStep);
        }
        this.#throwIfAborted(controller.signal);
        await Promise.race([this.initialize(), abortSignal.promise]);
        this.#throwIfAborted(controller.signal);
        const execution = this.#execute(
          core,
          state,
          settlement,
          checkpoint.turnId,
          checkpoint.checkpointSequence,
          controller.signal,
          contextRecord.emitDelta
        );
        const executed = await Promise.race([execution, abortSignal.promise]);
        if (this.#clock.now() - startedAt > this.#budgets.maxWallClockMs) {
          throw new BoundaryFault(
            "STEP_TIMEOUT",
            `bounded engine step exceeded ${this.#budgets.maxWallClockMs}ms`
          );
        }
        const nextCheckpoint = await this.#createSuccessorCheckpoint(checkpoint, executed.state);
        this.#throwIfAborted(controller.signal);
        const result = await this.#attachCheckpoint(nextCheckpoint, executed.boundary);
        this.#throwIfAborted(controller.signal);
        return result;
      } catch (error) {
        if (error instanceof PiRuntimeError && error.code === "INITIALIZATION_FAILED") {
          throw error;
        }
        const fault = error instanceof BoundaryFault ? error : new BoundaryFault("CORE_EXECUTION_FAILED", "bounded engine step failed", {
          cause: error
        });
        if (fault.code === "STEP_TIMEOUT" || fault.code === "TURN_ABORTED") {
          this.#poisoned = true;
          void this.#interruptActiveStep(activeStep);
        }
        controller.abort(fault);
        let nextCheckpoint;
        try {
          nextCheckpoint = await this.#createSuccessorCheckpoint(
            checkpoint,
            this.#terminalState(state.coreState, fault.code)
          );
        } catch (terminalError) {
          if (!(terminalError instanceof PiRuntimeError) || terminalError.code !== "INVALID_CHECKPOINT") {
            throw terminalError;
          }
          nextCheckpoint = await this.#createSuccessorCheckpoint(
            checkpoint,
            this.#terminalState(null, fault.code)
          );
        }
        try {
          return await this.#attachCheckpoint(nextCheckpoint, {
            kind: "turn_error",
            error: {
              code: fault.code,
              message: boundedErrorText(fault.message, fault.code, MAX_FAULT_MESSAGE_BYTES),
              retryable: false
            }
          });
        } catch (attachError) {
          if (!(attachError instanceof ProtocolValidationError)) throw attachError;
          return await this.#attachCheckpoint(nextCheckpoint, {
            kind: "turn_error",
            error: { code: fault.code, message: fault.code, retryable: false }
          });
        }
      } finally {
        this.#clock.clearTimeout(timeoutHandle);
        controller.signal.removeEventListener("abort", onAbort);
        this.#activeStep = null;
      }
    } finally {
      this.#stepClaimed = false;
      this.#validatingTurnId = null;
      this.#abortPending = false;
    }
  }
  async abortTurn(turnId) {
    boundedIdentifier(turnId, "turnId", "INVALID_CONTEXT");
    const activeStep = this.#activeStep;
    if (activeStep === null) {
      if (this.#validatingTurnId === turnId) this.#abortPending = true;
      return;
    }
    if (activeStep.turnId !== turnId) return;
    activeStep.controller.abort(
      new BoundaryFault("TURN_ABORTED", `turn ${turnId} was aborted`)
    );
    await this.#interruptActiveStep(activeStep);
  }
  /**
   * Pure input normalization for the SessionHost bridge. This parses checkpoint
   * structure and adapter state only; it grants no execution authority. step()
   * still verifies checkpoint digests and runtime identity and requires opaque
   * turn authority.
   */
  prepareSettlement(checkpoint, value) {
    const parsed = parseAgentCheckpoint(checkpoint);
    const state = parseAdapterState(
      decodeCanonicalCheckpointPayload(parsed.payloadBytes, this.#budgets.maxCheckpointBytes),
      this.#budgets,
      this.#coreFactory.modelPayloadCodec
    );
    return this.#prepareSettlement(state, value);
  }
  /** Normalize adapter data, then enforce the unchanged canonical wire contract. */
  #prepareSettlement(state, value) {
    const normalized = this.#coreFactory.normalizeSettlement === void 0 ? value : this.#coreFactory.normalizeSettlement(value, state.awaiting?.request ?? null);
    return parseEngineSettlement(normalized, this.#budgets.maxStepInputBytes, "stepContext.settlement");
  }
  #interruptActiveStep(activeStep) {
    if (activeStep.interruptPromise !== null) return activeStep.interruptPromise;
    const timeout = Promise.withResolvers();
    const timeoutHandle = this.#clock.setTimeout(
      () => timeout.resolve(),
      this.#budgets.maxWallClockMs
    );
    const interrupt = Promise.resolve().then(() => activeStep.core.abortTurn?.(activeStep.turnId));
    activeStep.interruptPromise = Promise.race([timeout.promise, interrupt]).catch(() => void 0).finally(() => this.#clock.clearTimeout(timeoutHandle));
    this.#cancelInitialization?.();
    return activeStep.interruptPromise;
  }
  async #execute(core, initial, settlement, turnId, checkpointSequence, signal, emitDelta) {
    let coreInput;
    let coreState = initial.coreState;
    if (settlement !== null) {
      const awaiting = initial.awaiting;
      if (awaiting === null) {
        throw new PiRuntimeError("UNEXPECTED_SETTLEMENT", "checkpoint has no awaiting effect");
      }
      let outcome = settlement.outcome;
      if (outcome.kind === "success" && awaiting.kind === "model") {
        outcome = {
          kind: "success",
          result: await this.#hooks.afterModelResponse(
            turnId,
            awaiting.request,
            outcome.result,
            signal
          )
        };
      }
      if (outcome.kind === "success" && awaiting.kind === "tool") {
        outcome = {
          kind: "success",
          result: await this.#hooks.afterToolCall(
            turnId,
            awaiting.request,
            outcome.result,
            signal
          )
        };
      }
      this.#throwIfAborted(signal);
      if (awaiting.kind === "tool") {
        const completedTools = [
          ...initial.completedTools,
          { request: awaiting.request, settlement: outcome }
        ];
        if (initial.pendingTools.length > 0 && outcome.kind === "success") {
          return this.#issueToolBoundary(
            turnId,
            coreState,
            initial.pendingTools,
            completedTools,
            signal
          );
        }
        coreInput = {
          kind: "tool_settlements",
          results: frozenProtocolClone(completedTools)
        };
      } else {
        coreInput = {
          kind: "effect_settlement",
          request: frozenProtocolClone(awaiting.request),
          settlement: frozenProtocolClone(outcome)
        };
      }
    } else if (initial.turnInput !== null) {
      await this.#hooks.beforeTurn(turnId, initial.turnInput, signal);
      this.#throwIfAborted(signal);
      coreInput = { kind: "turn_start", input: frozenProtocolClone(initial.turnInput) };
    } else {
      coreInput = { kind: "continue" };
    }
    let rawTransition;
    try {
      rawTransition = await core.advance(
        frozenSignalContext({
          sessionId: this.#identity.sessionId,
          turnId,
          runtimeRevisionDigest: this.#identity.runtimeRevisionDigest,
          state: coreState,
          input: coreInput,
          signal
        })
      );
    } catch (error) {
      if (error instanceof BoundaryFault) throw error;
      if (signal.aborted) throw signal.reason;
      throw new BoundaryFault("CORE_EXECUTION_FAILED", "AgentCore.advance failed", {
        cause: error
      });
    }
    this.#throwIfAborted(signal);
    const transition = parseCoreTransition(rawTransition, this.#budgets, this.#coreFactory.modelPayloadCodec);
    coreState = transition.state;
    if (transition.assistantDeltas !== void 0 && emitDelta !== void 0) {
      for (const delta of transition.assistantDeltas) {
        this.#throwIfAborted(signal);
        try {
          await emitDelta(frozenProtocolClone(delta));
        } catch {
        }
      }
    }
    this.#throwIfAborted(signal);
    switch (transition.kind) {
      case "checkpoint_only":
        return {
          boundary: { kind: "checkpoint" },
          state: this.#readyState(coreState)
        };
      case "model_request": {
        const patched = parseEffectRequestDraft(
          await this.#hooks.beforeModelRequest(turnId, transition.request, signal),
          this.#budgets.maxCoreOutputBytes,
          "patched.modelRequest",
          "EXTENSION_OUTPUT_INVALID"
        );
        if (patched.service !== "model") {
          throw new BoundaryFault(
            "EXTENSION_OUTPUT_INVALID",
            "beforeModelRequest cannot change the model service"
          );
        }
        if (core.modelOperation !== void 0 && patched.operation !== core.modelOperation) {
          throw new BoundaryFault(
            "EXTENSION_OUTPUT_INVALID",
            "beforeModelRequest selected an operation this core cannot settle"
          );
        }
        const request = await this.#intent(patched);
        return {
          boundary: { kind: "effect_request", request },
          state: {
            ...this.#readyState(coreState),
            status: "waiting_effect",
            awaiting: { kind: "model", request }
          }
        };
      }
      case "tool_requests": {
        const generatedParentOperationId = await digestStructuredValue(
          TOOL_BATCH_DIGEST_DOMAIN,
          DIGEST_SCHEMA_VERSION,
          {
            sessionId: this.#identity.sessionId,
            turnId,
            checkpointSequence
          }
        );
        const occurrenceKeys = /* @__PURE__ */ new Set();
        const requests = transition.requests.map((request, ordinal) => {
          const occurrence = request.parentOperationId === void 0 ? { ...request, parentOperationId: generatedParentOperationId, ordinal } : request;
          const occurrenceKey = `${occurrence.parentOperationId}\0${occurrence.ordinal}`;
          if (occurrenceKeys.has(occurrenceKey)) {
            throw new BoundaryFault(
              "CORE_OUTPUT_INVALID",
              "tool_requests contains a duplicate parentOperationId and ordinal occurrence"
            );
          }
          occurrenceKeys.add(occurrenceKey);
          return occurrence;
        });
        return this.#issueToolBoundary(
          turnId,
          coreState,
          requests,
          [],
          signal
        );
      }
      case "turn_complete": {
        await this.#hooks.afterTurn(turnId, transition.result, signal);
        this.#throwIfAborted(signal);
        return {
          boundary: { kind: "turn_complete", result: transition.result },
          state: this.#terminalState(coreState, "TURN_COMPLETE")
        };
      }
      case "turn_error":
        return {
          boundary: { kind: "turn_error", error: transition.error },
          state: this.#terminalState(coreState, transition.error.code)
        };
    }
  }
  async #issueToolBoundary(turnId, coreState, queue, completedTools, signal) {
    const [head, ...pendingTools] = queue;
    if (head === void 0) {
      throw new BoundaryFault("CORE_OUTPUT_INVALID", "tool queue unexpectedly became empty");
    }
    const patched = parseEffectRequestDraft(
      await this.#hooks.beforeToolCall(turnId, head, signal),
      this.#budgets.maxCoreOutputBytes,
      "patched.toolRequest",
      "EXTENSION_OUTPUT_INVALID"
    );
    if (patched.service === "model") {
      throw new BoundaryFault(
        "EXTENSION_OUTPUT_INVALID",
        "beforeToolCall cannot change a tool request into a model request"
      );
    }
    const replayPolicyStrength = {
      safe: 0,
      "idempotency-key": 1,
      confirm: 2,
      never: 3
    };
    if (replayPolicyStrength[patched.replayPolicy] < replayPolicyStrength[head.replayPolicy]) {
      throw new BoundaryFault(
        "EXTENSION_OUTPUT_INVALID",
        "beforeToolCall cannot weaken the tool replay policy"
      );
    }
    this.#throwIfAborted(signal);
    const request = await this.#intent(patched);
    return {
      boundary: { kind: "effect_request", request },
      state: {
        version: CHECKPOINT_STATE_VERSION,
        status: "waiting_effect",
        coreState,
        turnInput: null,
        beforeTurnCompleted: true,
        awaiting: { kind: "tool", request },
        pendingTools,
        completedTools,
        terminalCode: null
      }
    };
  }
  async #intent(draft) {
    const digestPayload = {
      service: draft.service,
      operation: draft.operation,
      replayPolicy: draft.replayPolicy,
      payload: draft.payload,
      ...draft.parentOperationId === void 0 ? {} : { parentOperationId: draft.parentOperationId, ordinal: draft.ordinal }
    };
    return {
      ...draft,
      requestDigest: await digestStructuredValue(
        EFFECT_REQUEST_DIGEST_DOMAIN,
        DIGEST_SCHEMA_VERSION,
        digestPayload
      )
    };
  }
  #readyState(coreState) {
    return {
      version: CHECKPOINT_STATE_VERSION,
      status: "ready",
      coreState,
      turnInput: null,
      beforeTurnCompleted: true,
      awaiting: null,
      pendingTools: [],
      completedTools: [],
      terminalCode: null
    };
  }
  #terminalState(coreState, terminalCode) {
    return {
      version: CHECKPOINT_STATE_VERSION,
      status: "terminal",
      coreState,
      turnInput: null,
      beforeTurnCompleted: true,
      awaiting: null,
      pendingTools: [],
      completedTools: [],
      terminalCode
    };
  }
  #requireTerminalHeadroom(state) {
    boundedProtocolValue(
      this.#terminalState(state.coreState, TERMINAL_HEADROOM_CODE),
      this.#budgets.maxCheckpointBytes,
      "checkpoint.terminalHeadroom",
      "INVALID_CHECKPOINT"
    );
  }
  #throwIfAborted(signal) {
    if (signal.aborted) {
      throw signal.reason instanceof BoundaryFault ? signal.reason : new BoundaryFault("TURN_ABORTED", "bounded engine step was aborted");
    }
  }
  async #createSuccessorCheckpoint(predecessor, state) {
    let stored = state;
    try {
      parseAdapterState(state, this.#budgets);
    } catch (error) {
      const codec = this.#coreFactory.modelPayloadCodec;
      if (!(error instanceof PiRuntimeError) || error.code !== "INVALID_CHECKPOINT" || state.awaiting?.kind !== "model" || codec === void 0 || !canCompactModelEnvelope(state, error)) throw error;
      const { request } = state.awaiting;
      const payload = codec.compact(state.coreState, request.payload);
      if (payload === void 0) throw error;
      stored = { ...state, awaiting: { kind: "model_compact", request: { ...request, payload } } };
      parseAdapterState(stored, this.#budgets, codec);
    }
    if (state.status !== "terminal") this.#requireTerminalHeadroom(state);
    const payloadBytes = encodeCanonicalCbor(stored, {
      maxBytes: this.#budgets.maxCheckpointBytes
    });
    const checkpoint = {
      kind: "engine",
      engineKind: "low-level",
      adapterAbiVersion: this.#identity.adapterAbiVersion,
      checkpointSchemaVersion: this.#identity.checkpointSchemaVersion,
      runtimeRevisionDigest: this.#identity.runtimeRevisionDigest,
      sessionId: this.#identity.sessionId,
      turnId: predecessor.turnId,
      checkpointSequence: predecessor.checkpointSequence + 1,
      predecessorDigest: await digestStructuredValue(
        CHECKPOINT_DIGEST_DOMAIN,
        DIGEST_SCHEMA_VERSION,
        predecessor
      ),
      payloadEncoding: "canonical-cbor",
      payloadBytes,
      payloadDigest: await digestBytes(payloadBytes)
    };
    return validateAgentCheckpoint(checkpoint);
  }
  async #attachCheckpoint(checkpoint, boundary) {
    let result;
    switch (boundary.kind) {
      case "checkpoint":
        result = { kind: "checkpoint", checkpoint };
        break;
      case "effect_request":
        result = { kind: "effect_request", checkpoint, request: boundary.request };
        break;
      case "turn_complete":
        result = { kind: "turn_complete", checkpoint, result: boundary.result };
        break;
      case "turn_error":
        result = { kind: "turn_error", checkpoint, error: boundary.error };
        break;
    }
    return validateEngineStepResult(result);
  }
};

// node_modules/.pnpm/@earendil-works+pi-ai@1.8.0_@smithy+signature-v4@5.7.3_google-auth-library@10.9.1_undici@7.30.2_ws@8.23.1/node_modules/@earendil-works/pi-ai/dist/utils/event-stream.js
var FifoQueue = class {
  incoming = [];
  outgoing = [];
  get length() {
    return this.incoming.length + this.outgoing.length;
  }
  enqueue(value) {
    this.incoming.push(value);
  }
  dequeue() {
    if (this.outgoing.length === 0) {
      while (this.incoming.length > 0) {
        this.outgoing.push(this.incoming.pop());
      }
    }
    return this.outgoing.pop();
  }
};
var EventStream = class {
  queue = new FifoQueue();
  waiting = new FifoQueue();
  done = false;
  finalResultPromise;
  resolveFinalResult;
  isComplete;
  extractResult;
  constructor(isComplete, extractResult) {
    this.isComplete = isComplete;
    this.extractResult = extractResult;
    this.finalResultPromise = new Promise((resolve) => {
      this.resolveFinalResult = resolve;
    });
  }
  push(event) {
    if (this.done)
      return;
    if (this.isComplete(event)) {
      this.done = true;
      this.resolveFinalResult(this.extractResult(event));
    }
    const waiter = this.waiting.dequeue();
    if (waiter) {
      waiter({ value: event, done: false });
    } else {
      this.queue.enqueue(event);
    }
  }
  end(result) {
    this.done = true;
    if (result !== void 0) {
      this.resolveFinalResult(result);
    }
    while (this.waiting.length > 0) {
      const waiter = this.waiting.dequeue();
      waiter({ value: void 0, done: true });
    }
  }
  async *[Symbol.asyncIterator]() {
    while (true) {
      if (this.queue.length > 0) {
        yield this.queue.dequeue();
      } else if (this.done) {
        return;
      } else {
        const result = await new Promise((resolve) => this.waiting.enqueue(resolve));
        if (result.done)
          return;
        yield result.value;
      }
    }
  }
  result() {
    return this.finalResultPromise;
  }
};
var AssistantMessageEventStream = class extends EventStream {
  #startedAt = Date.now();
  #startedAtMonotonic = performance.now();
  constructor() {
    super((event) => event.type === "done" || event.type === "error", (event) => {
      if (event.type === "done") {
        return event.message;
      } else if (event.type === "error") {
        return event.error;
      }
      throw new Error("Unexpected event type for final result");
    });
  }
  push(event) {
    if (event.type === "done")
      this.#time(event.message);
    else if (event.type === "error")
      this.#time(event.error);
    super.push(event);
  }
  end(result) {
    if (result !== void 0)
      this.#time(result);
    super.end(result);
  }
  #time(message) {
    if (this.done || message.durationMs !== void 0 || message.timestamp < this.#startedAt)
      return;
    message.durationMs = Math.max(0, Math.round(performance.now() - this.#startedAtMonotonic));
  }
};
function createAssistantMessageEventStream() {
  return new AssistantMessageEventStream();
}

// node_modules/.pnpm/@earendil-works+pi-ai@1.8.0_@smithy+signature-v4@5.7.3_google-auth-library@10.9.1_undici@7.30.2_ws@8.23.1/node_modules/@earendil-works/pi-ai/dist/utils/identity.js
var PI_ATTRIBUTION = { name: "pi", url: "https://pi.dev", categories: ["cli-agent"] };
function mergeClientIdentity(...sources) {
  let merged;
  for (const source of sources) {
    if (!source)
      continue;
    merged = { ...merged };
    if (source.userAgent !== void 0)
      merged.userAgent = source.userAgent;
    if (source.attribution !== void 0)
      merged.attribution = source.attribution;
    if (source.version !== void 0)
      merged.version = source.version;
  }
  return merged;
}

// node_modules/.pnpm/@earendil-works+pi-ai@1.8.0_@smithy+signature-v4@5.7.3_google-auth-library@10.9.1_undici@7.30.2_ws@8.23.1/node_modules/@earendil-works/pi-ai/dist/utils/transcript.js
function createInitialSystemMessage(systemPrompt, tools) {
  const hasSystemPrompt = systemPrompt !== void 0 && systemPrompt.length > 0;
  const hasTools = tools !== void 0 && tools.length > 0;
  if (!hasSystemPrompt && !hasTools)
    return void 0;
  return {
    role: "system",
    content: systemPrompt ?? "",
    ...hasTools ? { toolsAdded: tools } : {},
    timestamp: 0
  };
}
function normalizeContext(context) {
  const initialMessage = createInitialSystemMessage(context.systemPrompt, context.tools);
  const messages = initialMessage ? [initialMessage, ...context.messages] : context.messages;
  return { messages };
}
function isSystemMessage(message) {
  return message.role === "system";
}
function getCurrentTools(messages) {
  const tools = /* @__PURE__ */ new Map();
  for (const message of messages) {
    if (!isSystemMessage(message))
      continue;
    for (const tool of message.toolsRemoved ?? [])
      tools.delete(tool.name);
    for (const tool of message.toolsAdded ?? [])
      tools.set(tool.name, tool);
  }
  return [...tools.values()];
}
function toToolDeclaration(tool) {
  return {
    name: tool.name,
    description: tool.description,
    parameters: JSON.parse(JSON.stringify(tool.parameters)),
    ...tool.constrainedSampling === void 0 ? {} : { constrainedSampling: tool.constrainedSampling }
  };
}
function declarationsEqual(left, right) {
  return JSON.stringify(toToolDeclaration(left)) === JSON.stringify(toToolDeclaration(right));
}
function getToolStateChanges(previous, current) {
  const previousTools = new Map(previous.map((tool) => [tool.name, tool]));
  const currentTools = new Map(current.map((tool) => [tool.name, tool]));
  return {
    toolsAdded: current.filter((tool) => {
      const previousTool = previousTools.get(tool.name);
      return previousTool === void 0 || !declarationsEqual(previousTool, tool);
    }).map(toToolDeclaration),
    toolsRemoved: previous.filter((tool) => {
      const currentTool = currentTools.get(tool.name);
      return currentTool === void 0 || !declarationsEqual(tool, currentTool);
    }).map((tool) => ({ name: tool.name }))
  };
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/checks.js
var ALWAYS = () => true;
var NEVER = () => false;
var IS_STRING = (v) => typeof v === "string";
var IS_NUMBER = (v) => Number.isFinite(v);
var IS_INTEGER = (v) => Number.isInteger(v);
var IS_BOOLEAN = (v) => typeof v === "boolean";
var IS_NULL = (v) => v === null;
var IS_ARRAY = (v) => Array.isArray(v);
var IS_BYTES = (v) => v instanceof Uint8Array;
var IS_BIGINT = (v) => typeof v === "bigint";
var IS_UNDEFINED = (v) => v === void 0;
var IS_OBJECT = (v) => isObject(v);
function isObject(v) {
  return typeof v === "object" && v !== null && !Array.isArray(v) && !(v instanceof Uint8Array);
}
var TYPE_CHECKS = /* @__PURE__ */ new Map([
  ["string", IS_STRING],
  ["number", IS_NUMBER],
  ["integer", IS_INTEGER],
  ["boolean", IS_BOOLEAN],
  ["null", IS_NULL],
  ["array", IS_ARRAY],
  ["object", IS_OBJECT],
  ["bytes", IS_BYTES],
  ["bigint", IS_BIGINT],
  ["undefined", IS_UNDEFINED]
]);
var leaves = new WeakMap([
  [IS_STRING, [1, void 0]],
  [IS_NUMBER, [2, void 0]],
  [IS_INTEGER, [3, void 0]],
  [IS_BOOLEAN, [4, void 0]],
  [IS_NULL, [5, void 0]],
  [ALWAYS, [6, void 0]]
]);
function leafOf(check) {
  return leaves.get(check);
}
function leaf(code, arg, check) {
  leaves.set(check, [code, arg]);
  return check;
}
var Bounds = class {
  min;
  max;
  xmin;
  xmax;
  constructor(min, max, xmin, xmax) {
    this.min = min;
    this.max = max;
    this.xmin = xmin;
    this.xmax = xmax;
  }
};
function leafOk(code, x, arg) {
  switch (code) {
    case 1:
      return typeof x === "string";
    case 2:
      return Number.isFinite(x);
    case 3:
      return Number.isInteger(x);
    case 4:
      return typeof x === "boolean";
    case 5:
      return x === null;
    case 7:
      return x === arg;
    case 8: {
      const list = arg;
      for (let i = 0; i < list.length; i++)
        if (list[i] === x)
          return true;
      return false;
    }
    case 9:
      return (typeBits(x) & arg) !== 0;
    case 10:
      return Number.isInteger(x) && inBounds(x, arg);
    case 11:
      return Number.isFinite(x) && inBounds(x, arg);
    case 12:
      return typeof x === "string" && lengthOk(x, arg.min, arg.max);
    case 13:
      return typeof x === "string" && arg.test(x);
    default:
      return true;
  }
}
function inBounds(x, b) {
  return x >= b.min && x <= b.max && x > b.xmin && x < b.xmax;
}
var GUARD_NONE = 0;
var GUARD_STRICT = 1;
var GUARD_LOOSE = 2;
var CODE = 15;
var REQUIRED = 16;
var INHERITED = 32;
function and(parts) {
  switch (parts.length) {
    case 0:
      return ALWAYS;
    case 1:
      return parts[0];
    case 2: {
      const [a, b] = parts;
      return (v) => a(v) && b(v);
    }
    case 3: {
      const [a, b, c] = parts;
      return (v) => a(v) && b(v) && c(v);
    }
    default:
      return (v) => {
        for (let i = 0; i < parts.length; i++)
          if (!parts[i](v))
            return false;
        return true;
      };
  }
}
function indirect(slot) {
  return (v) => slot.check(v);
}
function scopedCheck(scope, uri, check) {
  return (v) => {
    scope.push(uri);
    const ok = check(v);
    scope.pop();
    return ok;
  };
}
function typeCheck(types) {
  if (types.length === 1)
    return (typeof types[0] === "string" ? TYPE_CHECKS.get(types[0]) : void 0) ?? NEVER;
  return maskCheck(typeMask(types));
}
var TYPE_BITS = /* @__PURE__ */ new Map([
  ["string", 1],
  ["number", 2],
  ["integer", 4],
  ["boolean", 8],
  ["null", 16],
  ["array", 32],
  ["object", 64],
  ["bytes", 128],
  ["bigint", 256],
  ["undefined", 512]
]);
function typeMask(types) {
  let mask = 0;
  for (const t of types)
    if (typeof t === "string")
      mask |= TYPE_BITS.get(t) ?? 0;
  return mask;
}
function typeBits(v) {
  switch (typeof v) {
    case "string":
      return 1;
    case "number":
      return Number.isInteger(v) ? 6 : Number.isFinite(v) ? 2 : 0;
    case "boolean":
      return 8;
    case "object":
      return v === null ? 16 : Array.isArray(v) ? 32 : v instanceof Uint8Array ? 128 : 64;
    case "bigint":
      return 256;
    case "undefined":
      return 512;
    default:
      return 0;
  }
}
function maskCheck(mask) {
  return leaf(9, mask, (v) => (typeBits(v) & mask) !== 0);
}
function maskedAnyCheck(mask, checks) {
  if (checks.length === 0)
    return maskCheck(mask);
  const rest = checks.length === 1 ? checks[0] : anyCheck(checks);
  return (v) => (typeBits(v) & mask) !== 0 || rest(v);
}
function bytesCheck(min, max) {
  return (v) => v instanceof Uint8Array && v.length >= min && v.length <= max;
}
function codePoints(s) {
  let n = 0;
  for (let i = 0; i < s.length; i++, n++) {
    const c = s.charCodeAt(i);
    if (c >= 55296 && c <= 56319 && i + 1 < s.length) {
      const next = s.charCodeAt(i + 1);
      if (next >= 56320 && next <= 57343)
        i++;
    }
  }
  return n;
}
function lengthOk(s, min, max) {
  const units = s.length;
  if (units < min)
    return false;
  if (units < 2 * min && codePoints(s) < min)
    return false;
  return units <= max || codePoints(s) <= max;
}
function stringCheck(strict, min, max, re, format) {
  if (re !== void 0 && min === 0 && max === Number.POSITIVE_INFINITY && format === void 0) {
    return strict ? leaf(13, re, (v) => typeof v === "string" && re.test(v)) : (v) => typeof v !== "string" || re.test(v);
  }
  if (re === void 0 && format === void 0) {
    return strict ? leaf(12, new Bounds(min, max, 0, 0), (v) => typeof v === "string" && lengthOk(v, min, max)) : (v) => typeof v !== "string" || lengthOk(v, min, max);
  }
  return (v) => {
    if (typeof v !== "string")
      return !strict;
    return lengthOk(v, min, max) && (re === void 0 || re.test(v)) && (format === void 0 || format(v));
  };
}
function numberCheck(mode, min, max, xmin, xmax, multipleOf) {
  const check = (v) => {
    if (typeof v !== "number" && typeof v !== "bigint")
      return mode === 0;
    if (mode === 3 ? typeof v !== "bigint" : mode !== 0 && !Number.isFinite(v))
      return false;
    if (mode === 2 && !Number.isInteger(v))
      return false;
    return v >= min && v <= max && v > xmin && v < xmax && (multipleOf === void 0 || isMultiple(v, multipleOf));
  };
  const plain = typeof min === "number" && typeof max === "number" && typeof xmin === "number" && typeof xmax === "number";
  if (mode === 0 || mode === 3 || multipleOf !== void 0 || !plain)
    return check;
  return leaf(mode === 2 ? 10 : 11, new Bounds(min, max, xmin, xmax), check);
}
function isMultiple(v, d) {
  if (typeof v === "bigint" || typeof d === "bigint") {
    if (typeof v === "number" && !Number.isInteger(v) || typeof d === "number" && !Number.isInteger(d))
      return false;
    const divisor = BigInt(d);
    return divisor !== 0n && BigInt(v) % divisor === 0n;
  }
  const q = v / d;
  if (Number.isInteger(q))
    return true;
  if (!Number.isFinite(q))
    return v % d === 0;
  const [vc, ve] = decimal(v);
  const [dc, de] = decimal(d);
  return ve >= de ? vc * 10n ** BigInt(ve - de) % dc === 0n : vc % (dc * 10n ** BigInt(de - ve)) === 0n;
}
function decimal(x) {
  const [mantissa, exponent = "0"] = Math.abs(x).toString().split("e");
  const point = mantissa.indexOf(".");
  const fraction = point < 0 ? 0 : mantissa.length - point - 1;
  return [BigInt(mantissa.replace(".", "")), Number(exponent) - fraction];
}
function guardObject(inner, strict) {
  return strict ? (v) => isObject(v) && inner(v) : (v) => !isObject(v) || inner(v);
}
function guardArray(inner, strict) {
  return strict ? (v) => Array.isArray(v) && inner(v) : (v) => !Array.isArray(v) || inner(v);
}
function declaredObject(entries2, requiredCount, closed, guard) {
  const n = entries2.length;
  return (v) => {
    if (guard !== GUARD_NONE && !isObject(v))
      return guard === GUARD_LOOSE;
    const o = v;
    let required = 0;
    let next = 0;
    for (const k in o) {
      let i = next;
      if (entries2[i] !== k) {
        i = 0;
        while (i < n && entries2[i] !== k)
          i += 3;
        if (i === n) {
          if (closed)
            return false;
          continue;
        }
      }
      next = i + 3;
      const x = o[k];
      const f = entries2[i + 2];
      if (x === void 0 && !(f & REQUIRED))
        continue;
      const c = f & CODE;
      if (c !== 0 ? !leafOk(c, x, entries2[i + 1]) : !entries2[i + 1](x))
        return false;
      if (f & REQUIRED)
        required++;
    }
    return required === requiredCount;
  };
}
function openObject(entries2, keys, extraRequired, patterns, additional, guard) {
  const known = patterns.length > 0 || additional !== void 0 ? new Set(keys) : void 0;
  return (v) => {
    if (guard !== GUARD_NONE && !isObject(v))
      return guard === GUARD_LOOSE;
    const o = v;
    for (let i = 0; i < entries2.length; i += 3) {
      const k = entries2[i];
      const x = o[k];
      const f = entries2[i + 2];
      if (x === void 0 && !(f & REQUIRED && Object.hasOwn(o, k)) || f & INHERITED && !Object.hasOwn(o, k)) {
        if (f & REQUIRED)
          return false;
        continue;
      }
      const c = f & CODE;
      if (c !== 0 ? !leafOk(c, x, entries2[i + 1]) : !entries2[i + 1](x))
        return false;
    }
    for (let i = 0; i < extraRequired.length; i++)
      if (!Object.hasOwn(o, extraRequired[i]))
        return false;
    if (known === void 0)
      return true;
    for (const k of Object.keys(o)) {
      let matched = known.has(k);
      for (let i = 0; i < patterns.length; i++) {
        if (patterns[i][0].test(k)) {
          matched = true;
          if (!patterns[i][1](o[k]))
            return false;
        }
      }
      if (!matched && additional !== void 0 && !additional(o[k]))
        return false;
    }
    return true;
  };
}
function propertyNamesCheck(check) {
  return (v) => {
    for (const k in v)
      if (!check(k))
        return false;
    return true;
  };
}
function propertyCountCheck(min, max) {
  return (v) => {
    let n = 0;
    for (const _ in v)
      n++;
    return n >= min && n <= max;
  };
}
function dependentRequiredCheck(entries2) {
  return (v) => {
    const o = v;
    for (const [k, list] of entries2)
      if (Object.hasOwn(o, k)) {
        for (const r of list)
          if (!Object.hasOwn(o, r))
            return false;
      }
    return true;
  };
}
function dependentSchemasCheck(entries2) {
  return (v) => {
    for (const [k, check] of entries2)
      if (Object.hasOwn(v, k) && !check(v))
        return false;
    return true;
  };
}
var NO_LEAF = [0, void 0];
function listCheck(guard, min, max, prefix, rest) {
  const n = prefix.length;
  const [code, arg] = (rest === void 0 ? void 0 : leafOf(rest)) ?? NO_LEAF;
  return (v) => {
    if (!Array.isArray(v))
      return guard === GUARD_LOOSE;
    const length = v.length;
    if (length < min || length > max)
      return false;
    const m = length < n ? length : n;
    for (let i = 0; i < m; i++)
      if (!prefix[i](v[i]))
        return false;
    if (rest === void 0)
      return true;
    if (code !== 0) {
      for (let i = n; i < length; i++)
        if (!leafOk(code, v[i], arg))
          return false;
      return true;
    }
    for (let i = n; i < length; i++)
      if (!rest(v[i]))
        return false;
    return true;
  };
}
function itemsCheck(prefix, rest) {
  return listCheck(GUARD_NONE, 0, Number.POSITIVE_INFINITY, prefix, rest);
}
function lengthCheck(min, max) {
  return (v) => v.length >= min && v.length <= max;
}
function containsCheck(check, min, max) {
  return (v) => {
    const list = v;
    let n = 0;
    for (let i = 0; i < list.length; i++)
      if (check(list[i]) && ++n > max)
        return false;
    return n >= min;
  };
}
function uniqueCheck(v) {
  const list = v;
  for (let i = 1; i < list.length; i++)
    for (let j = 0; j < i; j++)
      if (deepEqual(list[i], list[j]))
        return false;
  return true;
}
function enumCheck(values) {
  const primitives = values.filter((x) => typeof x !== "object" || x === null);
  if (primitives.length === values.length && primitives.length <= 8) {
    return leaf(8, primitives, (v) => {
      for (let i = 0; i < primitives.length; i++)
        if (primitives[i] === v)
          return true;
      return false;
    });
  }
  const set = new Set(primitives);
  const objects = values.filter((x) => typeof x === "object" && x !== null);
  return (v) => set.has(v) || typeof v === "object" && objects.some((o) => deepEqual(v, o));
}
function constCheck(value) {
  if (typeof value !== "object" || value === null)
    return leaf(7, value, (v) => v === value);
  return (v) => deepEqual(v, value);
}
function anyCheck(checks) {
  return (v) => {
    for (let i = 0; i < checks.length; i++)
      if (checks[i](v))
        return true;
    return false;
  };
}
function oneCheck(checks) {
  return (v) => {
    let n = 0;
    for (let i = 0; i < checks.length; i++)
      if (checks[i](v) && ++n > 1)
        return false;
    return n === 1;
  };
}
function notCheck(check) {
  return (v) => !check(v);
}
function ifCheck(cond, then, otherwise) {
  return (v) => cond(v) ? then(v) : otherwise(v);
}
function taggedCheck(key, tags, checks) {
  return (v) => {
    if (!isObject(v))
      return false;
    const tag = v[key];
    for (let i = 0; i < tags.length; i++)
      if (tags[i] === tag)
        return checks[i](v);
    return false;
  };
}
function deepEqual(a, b) {
  if (a === b)
    return true;
  if (typeof a !== "object" || typeof b !== "object" || a === null || b === null)
    return false;
  const array = Array.isArray(a);
  if (array !== Array.isArray(b))
    return false;
  if (array) {
    const x2 = a;
    const y2 = b;
    if (x2.length !== y2.length)
      return false;
    for (let i = 0; i < x2.length; i++)
      if (!deepEqual(x2[i], y2[i]))
        return false;
    return true;
  }
  const x = a;
  const y = b;
  const keys = Object.keys(x);
  if (keys.length !== Object.keys(y).length)
    return false;
  for (const k of keys)
    if (!Object.hasOwn(y, k) || !deepEqual(x[k], y[k]))
      return false;
  return true;
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/resolver.js
var DEFAULT_BASE = "https://json-schema.invalid/root.json";
var Resolver = class {
  draft;
  /** The base URI the root schema is walked from; walkers apply the root's own `$id` through `baseFor`. */
  rootBase = DEFAULT_BASE;
  /** Schema object to the base URI it was indexed under. */
  baseOf = /* @__PURE__ */ new Map();
  /** URI (with a `#name` fragment) of every `$dynamicAnchor`, to its schema. */
  dynamicAnchors = /* @__PURE__ */ new Map();
  root;
  options;
  registry = /* @__PURE__ */ new Map();
  rejectUnresolved;
  /** The references that named nothing and resolved to `false` (with `unresolvedRefs: "reject"`). */
  unresolved = /* @__PURE__ */ new Set();
  resources = /* @__PURE__ */ new Map();
  anchors = /* @__PURE__ */ new Map();
  indexed = false;
  constructor(root, options) {
    this.draft = options.draft === "7" ? "7" : "2020-12";
    this.root = root;
    this.options = options;
    this.rejectUnresolved = options.unresolvedRefs === "reject";
  }
  /**
   * The base URI of `node`, whose parent has `base`: its `$id` changes it, unless draft 7 makes the `$id` inert. Once
   * the schema is indexed, the indexed base (a resolved reference target already has its own).
   */
  baseFor(node, base) {
    let indexed = this.baseOf.get(node);
    if (indexed !== void 0)
      return indexed;
    const id = node.$id;
    if (typeof id !== "string")
      return base;
    if (!this.indexed) {
      this.ensureIndexed();
      indexed = this.baseOf.get(node);
      if (indexed !== void 0)
        return indexed;
    }
    if (this.draft === "7" && (typeof node.$ref === "string" || id.startsWith("#")))
      return base;
    return documentOf(resolveUri(id, base));
  }
  /** Indexes the root schema and the registered documents' URIs (once). */
  ensureIndexed() {
    if (this.indexed)
      return;
    this.indexed = true;
    for (const [uri, schema] of Object.entries(this.options.schemas ?? {})) {
      this.registry.set(documentOf(resolveUri(uri, DEFAULT_BASE)), schema);
    }
    this.resources.set(DEFAULT_BASE, this.root);
    this.index(this.root, DEFAULT_BASE);
  }
  /**
   * The schema a reference names, with the base URI it compiles under. Throws if it names nothing, or, with
   * `unresolvedRefs: "reject"`, resolves to `false`, the schema no value passes.
   */
  resolve(ref, base) {
    this.ensureIndexed();
    if (!this.rejectUnresolved)
      return this.find(ref, base);
    try {
      return this.find(ref, base);
    } catch {
      this.unresolved.add(resolveUri(ref, base));
      return { node: false, base };
    }
  }
  /** Whether `ref`, from `base`, named nothing and resolved to `false`. */
  isUnresolved(ref, base) {
    return this.unresolved.has(resolveUri(ref, base));
  }
  find(ref, base) {
    const uri = resolveUri(ref, base);
    const doc = documentOf(uri);
    const fragment = uri.length > doc.length ? decodeURIComponent(uri.slice(doc.length + 1)) : "";
    const root = this.resources.has(doc) ? this.resources.get(doc) : this.load(doc);
    if (root === void 0)
      throw new Error(`Unresolved $ref ${ref} (no schema registered for ${doc})`);
    if (fragment === "")
      return { node: root, base: doc };
    if (fragment.startsWith("/"))
      return this.pointer(root, doc, fragment);
    const target = this.anchors.get(`${doc}#${fragment}`);
    if (target === void 0)
      throw new Error(`Unresolved $ref ${ref} (no anchor ${fragment} in ${doc})`);
    return { node: target, base: this.baseOf.get(target) ?? doc };
  }
  /** Whether `node` is the root of the schema resource at `base`. */
  isResource(node, base) {
    this.ensureIndexed();
    return this.resources.get(base) === node;
  }
  // Walks only keywords that hold subschemas: an `$id` inside `enum`, `const` or an unknown keyword names nothing.
  index(node, base) {
    if (!isSchemaObject(node) || this.baseOf.has(node))
      return;
    let b = base;
    const refOnly = this.draft === "7" && typeof node.$ref === "string";
    if (!refOnly && typeof node.$id === "string") {
      if (this.draft === "7" && node.$id.startsWith("#"))
        this.anchors.set(documentOf(b) + node.$id, node);
      else {
        const uri = resolveUri(node.$id, b);
        b = documentOf(uri);
        this.resources.set(b, node);
        if (uri.length > b.length + 1)
          this.anchors.set(uri, node);
      }
    }
    this.baseOf.set(node, b);
    if (refOnly)
      return;
    if (this.draft !== "7") {
      if (typeof node.$anchor === "string")
        this.anchors.set(`${b}#${node.$anchor}`, node);
      if (typeof node.$dynamicAnchor === "string") {
        this.anchors.set(`${b}#${node.$dynamicAnchor}`, node);
        this.dynamicAnchors.set(`${b}#${node.$dynamicAnchor}`, node);
      }
    }
    for (const key of SCHEMA_KEYWORDS)
      this.index(node[key], b);
    for (const key of MAP_KEYWORDS) {
      const map = node[key];
      if (isSchemaObject(map))
        for (const k of Object.keys(map))
          this.index(map[k], b);
    }
    for (const key of ARRAY_KEYWORDS) {
      const list = node[key];
      if (Array.isArray(list))
        for (const s of list)
          this.index(s, b);
    }
  }
  load(doc) {
    const schema = this.registry.get(doc);
    if (schema === void 0)
      return void 0;
    this.resources.set(doc, schema);
    this.index(schema, doc);
    return schema;
  }
  pointer(root, base, fragment) {
    let node = root;
    let b = base;
    for (const raw of fragment.split("/").slice(1)) {
      const key = raw.replace(/~1/g, "/").replace(/~0/g, "~");
      node = typeof node === "object" && node !== null && Object.hasOwn(node, key) ? node[key] : void 0;
      if (node === void 0)
        throw new Error(`Unresolved $ref #${fragment} in ${base}`);
      if (typeof node === "object" && node !== null)
        b = this.baseOf.get(node) ?? b;
    }
    return { node, base: b };
  }
};
var SCHEMA_KEYWORDS = [
  "additionalProperties",
  "propertyNames",
  "contains",
  "not",
  "if",
  "then",
  "else",
  "unevaluatedProperties",
  "unevaluatedItems",
  "additionalItems",
  "contentSchema",
  "items"
];
var MAP_KEYWORDS = ["properties", "patternProperties", "$defs", "definitions", "dependentSchemas", "dependencies"];
var ARRAY_KEYWORDS = ["allOf", "anyOf", "oneOf", "prefixItems", "items"];
function isSchemaObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
function resolveUri(ref, base) {
  try {
    return new URL(ref, base).href;
  } catch {
    return ref.startsWith("#") ? documentOf(base) + ref : ref;
  }
}
function documentOf(uri) {
  const hash = uri.indexOf("#");
  return hash < 0 ? uri : uri.slice(0, hash);
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/shared.js
function sharedRegex(source) {
  const hit = regexes.get(source)?.deref();
  if (hit !== void 0)
    return hit;
  let re;
  try {
    re = new RegExp(source, "u");
  } catch {
    re = new RegExp(source);
  }
  regexes.set(source, new WeakRef(re));
  regexCleanup.register(re, source);
  return re;
}
var regexes = /* @__PURE__ */ new Map();
var regexCleanup = new FinalizationRegistry((source) => {
  if (regexes.get(source)?.deref() === void 0)
    regexes.delete(source);
});

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/coerce.js
var Coercer = class {
  c;
  schema;
  /**
   * The (schema node, value) pairs pass 2 is converting through a re-entry point, as a stack. Conversion can enter
   * a node again with the same value only through a `$ref` or by wrapping a single value into an array (also for
   * schemas that cycle through shared JS objects): a recursive schema that meets a value no branch accepts would
   * convert it without end. A pair already on the stack (primitives by value, objects by reference) leaves the value
   * unchanged. Only those two points push, so schemas without references or wraps pay nothing.
   */
  entered = [];
  /** How often a re-entry was cut short in this coerce() call; results computed across one are not memoized. */
  cuts = 0;
  /**
   * Results of `$ref` targets by (node, value) within one coerce() call: a recursive union whose branches all
   * convert the same children (and all fail) would convert them once per branch, exponentially in the depth.
   */
  memo = void 0;
  constructor(compiler2, schema) {
    this.c = compiler2;
    this.schema = schema;
  }
  /** `value` coerced: a copy along the changed paths only, or `value` itself when nothing changes. */
  coerce(value) {
    const base = this.c.r.rootBase;
    const withoutNulls = this.dropOptionalNulls(value, this.schema, base);
    return this.coerceTypes(this.convertOnly(withoutNulls), this.schema, base);
  }
  /** Pass 2 alone, as TypeBox's `Value.Convert` (the TypeBox conformance tests run it). */
  convertOnly(value) {
    try {
      return this.convert(this.schema, this.c.r.rootBase, value);
    } finally {
      this.memo = void 0;
      this.cuts = 0;
    }
  }
  /** `node` converted for `value` at a re-entry point: unchanged when that pair is already being converted. */
  reenter(node, base, value, memoize) {
    const entered = this.entered;
    for (let i = 0; i < entered.length; i += 2) {
      if (entered[i] === node && Object.is(entered[i + 1], value)) {
        this.cuts++;
        return value;
      }
    }
    const memo = memoize ? this.memo?.get(node) : void 0;
    if (memo?.has(value))
      return memo.get(value);
    const cuts = this.cuts;
    entered.push(node, value);
    let result;
    try {
      result = this.convert(node, base, value);
    } finally {
      entered.length -= 2;
    }
    if (memoize && this.cuts === cuts) {
      this.memo ??= /* @__PURE__ */ new Map();
      let values = this.memo.get(node);
      if (values === void 0) {
        values = /* @__PURE__ */ new Map();
        this.memo.set(node, values);
      }
      values.set(value, result);
    }
    return result;
  }
  /** Whether `value` passes the schema `node`; undefined when `node` cannot be compiled. */
  passes(node, base, value) {
    try {
      return this.c.check(node, this.baseOf(node, base))(value);
    } catch {
      return void 0;
    }
  }
  baseOf(node, base) {
    return isSchemaObject(node) ? this.c.r.baseFor(node, base) : base;
  }
  // ---------------------------------------------------------------------------------------------------------------
  // Pass 1: optional nulls
  // ---------------------------------------------------------------------------------------------------------------
  dropOptionalNulls(value, schema, base) {
    if (!isSchemaObject(schema))
      return value;
    const b = this.baseOf(schema, base);
    if (Array.isArray(value)) {
      return mapItems(value, (item, i) => {
        const itemSchema = itemSchemaAt(schema, i);
        return itemSchema === void 0 ? item : this.dropOptionalNulls(item, itemSchema, b);
      });
    }
    if (!isPlainObject(value))
      return value;
    const properties = isSchemaObject(schema.properties) ? schema.properties : {};
    const patterns = isSchemaObject(schema.patternProperties) ? Object.entries(schema.patternProperties).map(([pattern, item]) => [sharedRegex(pattern), item]) : [];
    const additional = isSchemaObject(schema.additionalProperties) ? schema.additionalProperties : void 0;
    if (patterns.length === 0 && additional === void 0 && !isSchemaObject(schema.properties))
      return value;
    const required = new Set(Array.isArray(schema.required) ? schema.required : []);
    let out;
    const set = (key, next) => {
      if (next === (out ?? value)[key])
        return;
      out ??= { ...value };
      out[key] = next;
    };
    for (const [key, property] of Object.entries(properties)) {
      if (!Object.hasOwn(value, key))
        continue;
      const isRef = isSchemaObject(property) && typeof property.$ref === "string";
      if (value[key] === null && !required.has(key) && !isRef && this.passes(property, b, null) === false) {
        out ??= { ...value };
        delete out[key];
        continue;
      }
      set(key, this.dropOptionalNulls(value[key], property, b));
    }
    if (patterns.length > 0 || additional !== void 0) {
      for (const key of Object.keys(value)) {
        let matched = Object.hasOwn(properties, key);
        for (const [pattern, item] of patterns) {
          if (!pattern.test(key))
            continue;
          matched = true;
          set(key, this.dropOptionalNulls((out ?? value)[key], item, b));
        }
        if (!matched && additional !== void 0)
          set(key, this.dropOptionalNulls(value[key], additional, b));
      }
    }
    return out ?? value;
  }
  // ---------------------------------------------------------------------------------------------------------------
  // Pass 2: TypeBox's conversion rules
  // ---------------------------------------------------------------------------------------------------------------
  convert(node, base, value) {
    if (!isSchemaObject(node))
      return value;
    const b = this.baseOf(node, base);
    if (typeof node.$ref === "string") {
      let target;
      try {
        target = this.c.r.resolve(node.$ref, b);
      } catch {
        return value;
      }
      return isSchemaObject(target.node) ? this.reenter(target.node, target.base, value, true) : value;
    }
    return this.convertNode(node, b, value);
  }
  /** One schema node's conversion: its first keyword among `const`, `enum`, the unions, `allOf` and `type`. */
  convertNode(node, b, value) {
    if (Object.hasOwn(node, "const"))
      return convertLiteral(node.const, value);
    if (Array.isArray(node.enum))
      return this.convertEnum(node, node.enum, b, value);
    if (Array.isArray(node.anyOf))
      return this.convertUnion(node, node.anyOf, b, value);
    if (Array.isArray(node.oneOf))
      return this.convertUnion(node, node.oneOf, b, value);
    if (Array.isArray(node.allOf)) {
      let next = value;
      for (const member of node.allOf)
        next = this.convert(member, b, next);
      return this.convertMembers(node, b, next);
    }
    switch (node.type) {
      case "string":
        return orValue(tryString(value), value);
      case "number":
        return orValue(tryNumber(value), value);
      case "integer": {
        const result = tryNumber(value);
        return result === void 0 ? value : Math.trunc(result.value);
      }
      case "boolean":
        return orValue(tryBoolean(value), value);
      case "null":
        return orValue(tryNull(value), value);
      case "bigint":
        return orValue(tryBigInt(value), value);
      case "undefined":
        return orValue(tryUndefined(value), value);
      case "array":
        return this.convertArray(node, b, value);
      case "object":
        return this.convertObject(node, b, value);
      case void 0:
        if (node.properties !== void 0 || node.patternProperties !== void 0) {
          return this.convertObject(node, b, value);
        }
        if (node.items !== void 0 || node.prefixItems !== void 0)
          return this.convertArray(node, b, value);
        return value;
      default:
        return value;
    }
  }
  /** An enum is a union of its values: a member stays, else the first value the input converts to. */
  convertEnum(node, values, base, value) {
    if (values.some((member) => member === value))
      return value;
    for (const member of values) {
      const candidate = convertLiteral(member, value);
      if (candidate !== value && this.passes(node, base, candidate) === true)
        return candidate;
    }
    return value;
  }
  /**
   * A value one branch accepts stays; else the first branch's conversion that the whole union accepts. Branches are
   * converted in order and only until one is accepted, so a later recursive branch is not entered needlessly. A node
   * that also declares members (plain JSON Schema; TypeBox's never do) converts them into each candidate before it is
   * checked, so a branch is not discarded for a sibling property that is converted after it.
   */
  convertUnion(node, branches, base, value) {
    if (branches.some((branch) => this.passes(branch, base, value) === true))
      return this.convertMembers(node, base, value);
    for (const branch of branches) {
      const candidate = this.convertMembers(node, base, this.convert(branch, base, value));
      if (this.passes(node, base, candidate) === true)
        return candidate;
    }
    return this.convertMembers(node, base, value);
  }
  /** The object members of a union or intersection node, when it declares any. */
  convertMembers(node, base, value) {
    const declares = node.properties !== void 0 || node.patternProperties !== void 0 || node.additionalProperties !== void 0;
    return declares ? this.convertObject(node, base, value) : value;
  }
  convertArray(node, base, value) {
    const prefix = Array.isArray(node.items) ? node.items : Array.isArray(node.prefixItems) ? node.prefixItems : void 0;
    if (prefix !== void 0) {
      if (!Array.isArray(value))
        return value;
      const rest = Array.isArray(node.items) ? void 0 : node.items;
      return mapItems(value, (item2, i) => {
        const schema = i < prefix.length ? prefix[i] : rest;
        return schema === void 0 ? item2 : this.convert(schema, base, item2);
      });
    }
    if (Array.isArray(value)) {
      return node.items === void 0 ? value : mapItems(value, (item2) => this.convert(node.items, base, item2));
    }
    const item = node.items;
    return [isSchemaObject(item) ? this.reenter(item, base, value, false) : value];
  }
  convertObject(node, base, value) {
    if (!isPlainObject(value))
      return value;
    const properties = isSchemaObject(node.properties) ? node.properties : {};
    const patterns = isSchemaObject(node.patternProperties) ? Object.entries(node.patternProperties).map(([pattern, schema]) => [sharedRegex(pattern), schema]) : [];
    const additional = isSchemaObject(node.additionalProperties) ? node.additionalProperties : void 0;
    let out;
    for (const key of Object.keys(value)) {
      if (value[key] === void 0)
        continue;
      let next = value[key];
      let matched = Object.hasOwn(properties, key);
      if (matched)
        next = this.convert(properties[key], base, next);
      for (const [pattern, schema] of patterns) {
        if (!pattern.test(key))
          continue;
        matched = true;
        next = this.convert(schema, base, next);
      }
      if (!matched && additional !== void 0)
        next = this.convert(additional, base, next);
      if (next !== value[key]) {
        out ??= { ...value };
        out[key] = next;
      }
    }
    return out ?? value;
  }
  // ---------------------------------------------------------------------------------------------------------------
  // Pass 3: primitive coercion by type
  // ---------------------------------------------------------------------------------------------------------------
  coerceTypes(value, schema, base) {
    if (!isSchemaObject(schema))
      return value;
    const b = this.baseOf(schema, base);
    let next = value;
    if (Array.isArray(schema.allOf))
      for (const member of schema.allOf)
        next = this.coerceTypes(next, member, b);
    if (Array.isArray(schema.anyOf))
      next = this.coerceUnion(next, schema.anyOf, b);
    if (Array.isArray(schema.oneOf))
      next = this.coerceUnion(next, schema.oneOf, b);
    const types = typesOf(schema);
    const matchesUnionMember = types.length > 1 && types.some((type) => matchesType(next, type));
    if (types.length > 0 && !matchesUnionMember) {
      for (const type of types) {
        const candidate = coercePrimitive(next, type);
        if (candidate !== next) {
          next = candidate;
          break;
        }
      }
    }
    if (types.includes("object") && isPlainObject(next))
      next = this.coerceProperties(next, schema, b);
    if (types.includes("array") && Array.isArray(next))
      next = this.coerceItems(next, schema, b);
    return next;
  }
  coerceUnion(value, branches, base) {
    for (const branch of branches)
      if (this.passes(branch, base, value) === true)
        return value;
    for (const branch of branches) {
      const coerced = this.coerceTypes(value, branch, base);
      if (this.passes(branch, base, coerced) === true)
        return coerced;
    }
    return value;
  }
  coerceProperties(value, schema, base) {
    const properties = isSchemaObject(schema.properties) ? schema.properties : {};
    const patterns = isSchemaObject(schema.patternProperties) ? Object.entries(schema.patternProperties).map(([pattern, item]) => [sharedRegex(pattern), item]) : [];
    const additional = isSchemaObject(schema.additionalProperties) ? schema.additionalProperties : void 0;
    let out;
    const set = (key, next) => {
      if (next === (out ?? value)[key])
        return;
      out ??= { ...value };
      out[key] = next;
    };
    for (const [key, property] of Object.entries(properties)) {
      if (key in value)
        set(key, this.coerceTypes(value[key], property, base));
    }
    for (const key of Object.keys(value)) {
      let matched = Object.hasOwn(properties, key);
      for (const [pattern, item] of patterns) {
        if (!pattern.test(key))
          continue;
        matched = true;
        set(key, this.coerceTypes((out ?? value)[key], item, base));
      }
      if (!matched && additional !== void 0)
        set(key, this.coerceTypes(value[key], additional, base));
    }
    return out ?? value;
  }
  coerceItems(value, schema, base) {
    return mapItems(value, (item, i) => {
      const itemSchema = itemSchemaAt(schema, i);
      return isSchemaObject(itemSchema) ? this.coerceTypes(item, itemSchema, base) : item;
    });
  }
};
function itemSchemaAt(schema, index) {
  if (Array.isArray(schema.items))
    return schema.items[index];
  if (Array.isArray(schema.prefixItems) && index < schema.prefixItems.length)
    return schema.prefixItems[index];
  return schema.items;
}
function mapItems(items, map) {
  let out;
  for (let i = 0; i < items.length; i++) {
    const next = map(items[i], i);
    if (next === items[i])
      continue;
    out ??= items.slice();
    out[i] = next;
  }
  return out ?? items;
}
function orValue(result, value) {
  return result === void 0 ? value : result.value;
}
function convertLiteral(literal, value) {
  if (literal === value)
    return value;
  const result = typeof literal === "string" ? tryString(value) : typeof literal === "number" ? tryNumber(value) : typeof literal === "boolean" ? tryBoolean(value) : typeof literal === "bigint" ? tryBigInt(value) : void 0;
  return result !== void 0 && result.value === literal ? result.value : value;
}
function tryString(value) {
  if (typeof value === "bigint" || typeof value === "boolean" || isFiniteNumber(value))
    return { value: String(value) };
  if (value === null)
    return { value: "null" };
  if (typeof value === "string")
    return { value };
  if (value === void 0)
    return { value: "" };
  return void 0;
}
var MAX_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);
var MIN_BIGINT = BigInt(Number.MIN_SAFE_INTEGER);
function tryNumber(value) {
  if (typeof value === "bigint")
    return value <= MAX_BIGINT && value >= MIN_BIGINT ? { value: Number(value) } : void 0;
  if (typeof value === "boolean")
    return { value: value ? 1 : 0 };
  if (isFiniteNumber(value))
    return { value };
  if (value === null || value === void 0)
    return { value: 0 };
  if (typeof value !== "string")
    return void 0;
  const coerced = +value;
  if (Number.isFinite(coerced))
    return { value: coerced };
  const lowercase = value.toLowerCase();
  if (lowercase === "false")
    return { value: 0 };
  if (lowercase === "true")
    return { value: 1 };
  const big = bigIntOfString(value);
  return big !== void 0 && big <= MAX_BIGINT && big >= MIN_BIGINT ? { value: Number(big) } : void 0;
}
function bigIntOfString(value) {
  if (/^-?(0|[1-9]\d*)n$/.test(value))
    return BigInt(value.slice(0, -1));
  if (/^-?(0|[1-9]\d*)\.\d+$/.test(value))
    return BigInt(value.split(".")[0]);
  if (/^-?(0|[1-9]\d*)$/.test(value))
    return BigInt(value);
  return void 0;
}
function tryBigInt(value) {
  if (typeof value === "bigint")
    return { value };
  if (typeof value === "boolean")
    return { value: value ? 1n : 0n };
  if (isFiniteNumber(value))
    return { value: BigInt(Math.trunc(value)) };
  if (value === null || value === void 0)
    return { value: 0n };
  if (typeof value !== "string")
    return void 0;
  const big = bigIntOfString(value);
  if (big !== void 0)
    return { value: big };
  const lowercase = value.toLowerCase();
  return lowercase === "false" ? { value: 0n } : lowercase === "true" ? { value: 1n } : void 0;
}
function tryUndefined(value) {
  if (value === void 0 || value === null || value === 0n || value === false || value === 0)
    return { value: void 0 };
  if (typeof value !== "string")
    return void 0;
  const lowercase = value.toLowerCase();
  return lowercase === "undefined" || lowercase === "null" || value === "" || value === "0" ? { value: void 0 } : void 0;
}
function tryBoolean(value) {
  if (typeof value === "bigint")
    return value === 0n ? { value: false } : value === 1n ? { value: true } : void 0;
  if (typeof value === "boolean")
    return { value };
  if (isFiniteNumber(value))
    return value === 0 ? { value: false } : value === 1 ? { value: true } : void 0;
  if (value === null || value === void 0)
    return { value: false };
  if (typeof value !== "string")
    return void 0;
  const lowercase = value.toLowerCase();
  if (lowercase === "false" || value === "0")
    return { value: false };
  if (lowercase === "true" || value === "1")
    return { value: true };
  return void 0;
}
function tryNull(value) {
  if (typeof value === "bigint")
    return value === 0n ? { value: null } : void 0;
  if (typeof value === "boolean")
    return value === false ? { value: null } : void 0;
  if (isFiniteNumber(value))
    return value === 0 ? { value: null } : void 0;
  if (value === null || value === void 0)
    return { value: null };
  if (typeof value !== "string")
    return void 0;
  const lowercase = value.toLowerCase();
  return lowercase === "undefined" || lowercase === "null" || value === "" || value === "0" ? { value: null } : void 0;
}
function isFiniteNumber(value) {
  return typeof value === "number" && Number.isFinite(value);
}
function typesOf(schema) {
  if (typeof schema.type === "string")
    return [schema.type];
  if (Array.isArray(schema.type))
    return schema.type.filter((type) => typeof type === "string");
  return [];
}
function matchesType(value, type) {
  switch (type) {
    case "number":
      return Number.isFinite(value);
    case "integer":
      return typeof value === "number" && Number.isInteger(value);
    case "boolean":
      return typeof value === "boolean";
    case "string":
      return typeof value === "string";
    case "null":
      return value === null;
    case "bigint":
      return typeof value === "bigint";
    case "undefined":
      return value === void 0;
    case "array":
      return Array.isArray(value);
    case "object":
      return isPlainObject(value);
    default:
      return false;
  }
}
function coercePrimitive(value, type) {
  switch (type) {
    case "number":
    case "integer": {
      if (value === null)
        return 0;
      if (typeof value === "string" && value.trim() !== "") {
        const parsed = Number(value);
        if (type === "number" ? Number.isFinite(parsed) : Number.isInteger(parsed))
          return parsed;
      }
      if (typeof value === "boolean")
        return value ? 1 : 0;
      return value;
    }
    case "boolean":
      if (value === null)
        return false;
      if (value === "true" || value === 1)
        return true;
      if (value === "false" || value === 0)
        return false;
      return value;
    case "string":
      if (value === null)
        return "";
      if (typeof value === "number" || typeof value === "boolean")
        return String(value);
      return value;
    case "null":
      return value === "" || value === 0 || value === false ? null : value;
    default:
      return value;
  }
}
function isPlainObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/annotations.js
function newAnnotations() {
  return { props: null, allProps: false, items: 0, allItems: false, indexes: null };
}
function merge(a, b) {
  if (b.props !== null)
    for (const k of b.props)
      addProp(a, k);
  a.allProps ||= b.allProps;
  if (b.items > a.items)
    a.items = b.items;
  a.allItems ||= b.allItems;
  if (b.indexes !== null)
    for (const i of b.indexes)
      addIndex(a, i);
}
function addProp(a, key) {
  if (a.props === null)
    a.props = /* @__PURE__ */ new Set();
  a.props.add(key);
}
function addIndex(a, index) {
  if (a.indexes === null)
    a.indexes = /* @__PURE__ */ new Set();
  a.indexes.add(index);
}
var ANNOTATING_TRUE = () => true;
var ANNOTATING_FALSE = () => false;
function indirectAnnotating(slot) {
  return (v, a) => slot.check(v, a);
}
function ignoreAnnotations(check) {
  return (v) => check(v);
}
function withFreshAnnotations(check) {
  return (v) => check(v, newAnnotations());
}
function scopedAnnotating(scope, uri, check) {
  return (v, a) => {
    scope.push(uri);
    const ok = check(v, a);
    scope.pop();
    return ok;
  };
}
function isolateAnnotations(check) {
  return (v, a) => {
    const b = newAnnotations();
    if (!check(v, b))
      return false;
    merge(a, b);
    return true;
  };
}
function annotateAll(plain, parts) {
  return (v, a) => {
    if (!plain(v))
      return false;
    for (let i = 0; i < parts.length; i++)
      if (!parts[i](v, a))
        return false;
    return true;
  };
}
function annotateObject(props, patterns, additional) {
  const declared = new Set(props.map(([k]) => k));
  return (v, a) => {
    if (!isObject(v))
      return true;
    const seen = [];
    for (const [k, check] of props) {
      if (!Object.hasOwn(v, k))
        continue;
      if (!check(v[k]))
        return false;
      seen.push(k);
    }
    for (const k of Object.keys(v)) {
      let matched = declared.has(k);
      for (const [re, check] of patterns) {
        if (re.test(k)) {
          if (!check(v[k]))
            return false;
          matched = true;
          seen.push(k);
        }
      }
      if (!matched && additional !== void 0) {
        if (!additional(v[k]))
          return false;
        seen.push(k);
      }
    }
    for (const k of seen)
      addProp(a, k);
    return true;
  };
}
function annotateArray(prefix, rest, contains, minContains, maxContains) {
  return (v, a) => {
    if (!Array.isArray(v))
      return true;
    const m = Math.min(v.length, prefix.length);
    for (let i = 0; i < m; i++)
      if (!prefix[i](v[i]))
        return false;
    if (rest !== void 0) {
      for (let i = prefix.length; i < v.length; i++)
        if (!rest(v[i]))
          return false;
      a.allItems = true;
    }
    if (m > a.items)
      a.items = m;
    if (contains !== void 0) {
      let n = 0;
      for (let i = 0; i < v.length; i++) {
        if (contains(v[i])) {
          n++;
          addIndex(a, i);
        }
      }
      if (n < minContains || n > maxContains)
        return false;
    }
    return true;
  };
}
function annotateAny(branches, exactlyOne) {
  return (v, a) => {
    let n = 0;
    for (const branch of branches) {
      const b = newAnnotations();
      if (branch(v, b)) {
        n++;
        merge(a, b);
      }
    }
    return exactlyOne ? n === 1 : n > 0;
  };
}
function annotateIf(cond, then, otherwise) {
  return (v, a) => {
    const b = newAnnotations();
    if (cond(v, b)) {
      merge(a, b);
      return then === void 0 || then(v, a);
    }
    return otherwise === void 0 || otherwise(v, a);
  };
}
function annotateDependent(key, check) {
  return (v, a) => !isObject(v) || !Object.hasOwn(v, key) || check(v, a);
}
function unevaluatedProperties(check) {
  return (v, a) => {
    if (!isObject(v) || a.allProps)
      return true;
    for (const k of Object.keys(v))
      if (!(a.props?.has(k) ?? false) && !check(v[k]))
        return false;
    a.allProps = true;
    return true;
  };
}
function unevaluatedItems(check) {
  return (v, a) => {
    if (!Array.isArray(v) || a.allItems)
      return true;
    for (let i = a.items; i < v.length; i++)
      if (!(a.indexes?.has(i) ?? false) && !check(v[i]))
        return false;
    a.allItems = true;
    return true;
  };
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/compiler.js
var RESTART = /* @__PURE__ */ Symbol("restart");
var Compiler = class {
  r;
  draft;
  formats;
  /** Whether checks track the dynamic scope (the schema has a bookended `$dynamicRef`). */
  dynamic;
  schema;
  scope;
  cache = /* @__PURE__ */ new Map();
  annotatingCache = /* @__PURE__ */ new Map();
  constructor(schema, options, dynamic) {
    this.schema = schema;
    this.r = new Resolver(schema, options);
    this.draft = this.r.draft;
    this.formats = options.formats;
    this.dynamic = dynamic;
    this.scope = [];
  }
  /** The check of the root schema. */
  root() {
    return this.check(this.schema, this.r.rootBase);
  }
  /** The check of a schema (cached by schema object; a recursive reference goes through an indirection). */
  check(node, base) {
    if (node === true)
      return ALWAYS;
    if (node === false)
      return NEVER;
    if (!isSchemaObject(node))
      throw new Error(`A schema must be an object or a boolean, got ${JSON.stringify(node)}`);
    const cached = this.cache.get(node);
    if (cached !== void 0)
      return cached;
    const bare = this.bareType(node);
    if (bare !== void 0)
      return bare;
    const slot = { check: void 0 };
    this.cache.set(node, indirect(slot));
    const check = this.build(node, this.r.baseFor(node, base));
    slot.check = check;
    this.cache.set(node, check);
    return check;
  }
  build(node, base) {
    if (this.draft === "7" && typeof node.$ref === "string")
      return this.ref(node.$ref, base);
    if (this.draft !== "7" && (node.unevaluatedProperties !== void 0 || node.unevaluatedItems !== void 0)) {
      return withFreshAnnotations(this.annotating(node, base));
    }
    const check = this.plain(node, base);
    return this.dynamic && this.r.isResource(node, base) ? scopedCheck(this.scope, base, check) : check;
  }
  /**
   * The module-level check of a schema that is only a `type` (with annotations), `ALWAYS` for one with no assertion
   * at all; undefined for every other schema. These are the most common subschemas and cost nothing to share.
   */
  bareType(node) {
    let type;
    for (const k in node) {
      if (k === "type")
        type = node.type;
      else if (!NEUTRAL_KEYWORDS.has(k))
        return void 0;
    }
    if (type === void 0)
      return ALWAYS;
    return typeof type === "string" ? TYPE_CHECKS.get(type) : void 0;
  }
  /** Every keyword of `node`, not tracking annotations. */
  plain(node, base) {
    const parts = [];
    const types = node.type === void 0 ? void 0 : Array.isArray(node.type) ? node.type : [node.type];
    const single = types?.length === 1 ? types[0] : void 0;
    let typeInGroup = false;
    if (single === "bytes") {
      parts.push(bytesCheck(number(node.minLength) ?? 0, number(node.maxLength) ?? Number.POSITIVE_INFINITY));
      typeInGroup = true;
    } else {
      const string = this.stringGroup(node, single === "string");
      if (string !== void 0)
        parts.push(string);
      const numeric = single === "number" || single === "integer" || single === "bigint";
      const mode = single === "number" ? 1 : single === "integer" ? 2 : single === "bigint" ? 3 : 0;
      const number2 = this.numberGroup(node, mode);
      if (number2 !== void 0)
        parts.push(number2);
      const object = this.objectGroup(node, base, single === "object");
      if (object !== void 0)
        parts.push(object);
      const array = this.arrayGroup(node, base, single === "array");
      if (array !== void 0)
        parts.push(array);
      typeInGroup = single === "string" && string !== void 0 || numeric && number2 !== void 0 || single === "object" && object !== void 0 || single === "array" && array !== void 0;
    }
    if (types !== void 0 && !typeInGroup)
      parts.unshift(typeCheck(types));
    this.inPlace(node, base, parts);
    return and(parts);
  }
  // The keywords that apply to the value itself, whatever its type.
  inPlace(node, base, parts) {
    if (Array.isArray(node.enum))
      parts.push(enumCheck(node.enum));
    if (Object.hasOwn(node, "const"))
      parts.push(constCheck(node.const));
    if (Array.isArray(node.allOf))
      parts.push(and(node.allOf.map((s) => this.check(s, base))));
    if (Array.isArray(node.anyOf))
      parts.push(this.union(node.anyOf, base, false));
    if (Array.isArray(node.oneOf))
      parts.push(this.union(node.oneOf, base, true));
    if (node.not !== void 0)
      parts.push(notCheck(this.check(node.not, base)));
    if (node.if !== void 0 && (node.then !== void 0 || node.else !== void 0)) {
      const then = node.then === void 0 ? ALWAYS : this.check(node.then, base);
      const otherwise = node.else === void 0 ? ALWAYS : this.check(node.else, base);
      parts.push(ifCheck(this.check(node.if, base), then, otherwise));
    }
    if (typeof node.$ref === "string")
      parts.push(this.ref(node.$ref, base));
    if (this.draft !== "7" && typeof node.$dynamicRef === "string") {
      parts.push(this.dynamicRef(node.$dynamicRef, base));
    }
  }
  union(branches, base, exactlyOne) {
    const checks = () => branches.map((s) => this.check(s, base));
    return constUnion(branches, exactlyOne) ?? this.tagged(branches, base) ?? (exactlyOne ? oneCheck(checks()) : anyOf(checks()));
  }
  ref(ref, base) {
    const target = this.r.resolve(ref, base);
    const check = this.check(target.node, target.base);
    return this.dynamic && target.base !== base ? scopedCheck(this.scope, target.base, check) : check;
  }
  dynamicRef(ref, base) {
    const resolved = this.bookended(ref, base);
    if (resolved === void 0)
      return this.ref(ref, base);
    const { initial, name } = resolved;
    const fallback = this.check(initial.node, initial.base);
    const lookup = this.dynamicLookup(name, (node, b) => this.check(node, b));
    const scope = this.scope;
    return (v) => {
      for (let i = 0; i < scope.length; i++) {
        const check = lookup(scope[i]);
        if (check !== null)
          return check(v);
      }
      return fallback(v);
    };
  }
  /** The initial target and anchor name of a `$dynamicRef` that resolves dynamically, or undefined for a plain ref. */
  bookended(ref, base) {
    const initial = this.r.resolve(ref, base);
    const uri = resolveUri(ref, base);
    const name = uri.slice(documentOf(uri).length + 1);
    const anchored = isSchemaObject(initial.node) && initial.node.$dynamicAnchor === name;
    if (name === "" || name.startsWith("/") || !anchored)
      return void 0;
    if (!this.dynamic)
      throw RESTART;
    return { initial, name };
  }
  // Resolved at run time against the dynamic scope, so a schema with a bookended $dynamicRef keeps its compiler.
  dynamicLookup(name, compile2) {
    const found = /* @__PURE__ */ new Map();
    return (uri) => {
      const key = `${uri}#${name}`;
      let check = found.get(key);
      if (check === void 0) {
        const target = this.r.dynamicAnchors.get(key);
        check = target === void 0 ? null : compile2(target, this.r.baseOf.get(target) ?? uri);
        found.set(key, check);
      }
      return check;
    };
  }
  /** anyOf/oneOf whose branches are all objects with a distinct required const on one key: the tag picks the branch. */
  tagged(branches, base) {
    if (branches.length < 2)
      return void 0;
    const resolved = [];
    for (const branch of branches) {
      if (!isSchemaObject(branch))
        return void 0;
      const ref = typeof branch.$ref === "string" && Object.keys(branch).length === 1 ? branch.$ref : void 0;
      const node = ref === void 0 ? branch : this.r.resolve(ref, this.r.baseFor(branch, base)).node;
      if (!isSchemaObject(node))
        return void 0;
      resolved.push(node);
    }
    const first = resolved[0].properties;
    if (!isSchemaObject(first))
      return void 0;
    for (const key of Object.keys(first)) {
      const tags = resolved.map((s) => tagOf(s, key));
      if (tags.some((t) => t === void 0) || new Set(tags).size !== tags.length)
        continue;
      return taggedCheck(key, tags, branches.map((s) => this.check(s, base)));
    }
    return void 0;
  }
  stringGroup(node, strict) {
    const min = number(node.minLength) ?? 0;
    const max = number(node.maxLength) ?? Number.POSITIVE_INFINITY;
    const re = typeof node.pattern === "string" ? sharedRegex(node.pattern) : void 0;
    const format = this.formats !== void 0 && typeof node.format === "string" && Object.hasOwn(this.formats, node.format) ? this.formats[node.format] : void 0;
    if (min === 0 && max === Number.POSITIVE_INFINITY && re === void 0 && format === void 0)
      return void 0;
    return stringCheck(strict, min, max, re, format);
  }
  numberGroup(node, mode) {
    const min = bound(node.minimum);
    const max = bound(node.maximum);
    const xmin = bound(node.exclusiveMinimum);
    const xmax = bound(node.exclusiveMaximum);
    const multipleOf = bound(node.multipleOf);
    if ([min, max, xmin, xmax, multipleOf].every((x) => x === void 0))
      return void 0;
    const inf = Number.POSITIVE_INFINITY;
    return numberCheck(mode, min ?? -inf, max ?? inf, xmin ?? -inf, xmax ?? inf, multipleOf);
  }
  objectGroup(node, base, strict) {
    const onlyCore = OBJECT_EXTRAS.every((k) => node[k] === void 0);
    const core = this.objectCore(node, base, onlyCore ? strict ? GUARD_STRICT : GUARD_LOOSE : GUARD_NONE);
    if (core !== void 0 && onlyCore)
      return core;
    const parts = core === void 0 ? [] : [core];
    if (node.propertyNames !== void 0)
      parts.push(propertyNamesCheck(this.check(node.propertyNames, base)));
    const minProperties = number(node.minProperties);
    const maxProperties = number(node.maxProperties);
    if (minProperties !== void 0 || maxProperties !== void 0) {
      parts.push(propertyCountCheck(minProperties ?? 0, maxProperties ?? Number.POSITIVE_INFINITY));
    }
    const dependentRequired = [];
    const dependentSchemas = [];
    if (this.draft !== "7") {
      for (const [k, list] of entries(node.dependentRequired))
        if (Array.isArray(list))
          dependentRequired.push([k, list]);
      for (const [k, s] of entries(node.dependentSchemas))
        dependentSchemas.push([k, this.check(s, base)]);
    }
    for (const [k, d] of entries(node.dependencies)) {
      if (Array.isArray(d))
        dependentRequired.push([k, d]);
      else
        dependentSchemas.push([k, this.check(d, base)]);
    }
    if (dependentRequired.length > 0)
      parts.push(dependentRequiredCheck(dependentRequired));
    if (dependentSchemas.length > 0)
      parts.push(dependentSchemasCheck(dependentSchemas));
    if (parts.length === 0)
      return strict ? IS_OBJECT : void 0;
    return guardObject(and(parts), strict);
  }
  objectCore(node, base, guard) {
    const properties = isSchemaObject(node.properties) ? node.properties : {};
    const required = Array.isArray(node.required) ? node.required.filter((k) => typeof k === "string") : [];
    const patterns = isSchemaObject(node.patternProperties) ? node.patternProperties : {};
    const additional = node.additionalProperties;
    const keys = Object.keys(properties);
    const patternKeys = Object.keys(patterns);
    if (keys.length + required.length + patternKeys.length === 0 && (additional === void 0 || additional === true)) {
      return void 0;
    }
    const entries2 = [];
    for (const k of keys) {
      const check = this.check(properties[k], base);
      const leaf2 = leafOf(check);
      const flags = (leaf2?.[0] ?? 0) | (required.includes(k) ? REQUIRED : 0) | (k in Object.prototype ? INHERITED : 0);
      entries2.push(k, leaf2 === void 0 ? check : leaf2[1], flags);
    }
    const extraRequired = required.filter((k) => !Object.hasOwn(properties, k));
    const pats = patternKeys.map((p) => [sharedRegex(p), this.check(patterns[p], base)]);
    const extra = additional === void 0 || additional === true ? void 0 : this.check(additional, base);
    if (pats.length === 0 && extraRequired.length === 0 && (extra === void 0 || additional === false)) {
      const requiredCount = keys.filter((k) => required.includes(k)).length;
      return declaredObject(entries2, requiredCount, additional === false, guard);
    }
    return openObject(entries2, keys, extraRequired, pats, extra, guard);
  }
  arrayGroup(node, base, strict) {
    let prefix = [];
    let rest;
    if (Array.isArray(node.items)) {
      prefix = node.items;
      rest = node.additionalItems;
    } else {
      if (this.draft !== "7" && Array.isArray(node.prefixItems))
        prefix = node.prefixItems;
      rest = node.items;
    }
    const prefixChecks = prefix.map((s) => this.check(s, base));
    const restCheck = rest === void 0 || rest === true ? void 0 : this.check(rest, base);
    const minItems = number(node.minItems);
    const maxItems = number(node.maxItems);
    if (node.contains === void 0 && node.uniqueItems !== true && (prefixChecks.length > 0 || restCheck !== void 0)) {
      const guard = strict ? GUARD_STRICT : GUARD_LOOSE;
      return listCheck(guard, minItems ?? 0, maxItems ?? Number.POSITIVE_INFINITY, prefixChecks, restCheck);
    }
    const parts = [];
    if (prefixChecks.length > 0 || restCheck !== void 0)
      parts.push(itemsCheck(prefixChecks, restCheck));
    if (minItems !== void 0 || maxItems !== void 0) {
      parts.push(lengthCheck(minItems ?? 0, maxItems ?? Number.POSITIVE_INFINITY));
    }
    if (node.contains !== void 0) {
      const min = this.draft === "7" ? 1 : number(node.minContains) ?? 1;
      const max = this.draft === "7" ? Number.POSITIVE_INFINITY : number(node.maxContains) ?? Number.POSITIVE_INFINITY;
      parts.push(containsCheck(this.check(node.contains, base), min, max));
    }
    if (node.uniqueItems === true)
      parts.push(uniqueCheck);
    if (parts.length === 0)
      return strict ? IS_ARRAY : void 0;
    return guardArray(and(parts), strict);
  }
  /** The annotating check of a schema evaluated in place (only below `unevaluatedProperties`/`unevaluatedItems`). */
  annotating(node, base) {
    if (node === true)
      return ANNOTATING_TRUE;
    if (node === false)
      return ANNOTATING_FALSE;
    if (!isSchemaObject(node))
      throw new Error(`A schema must be an object or a boolean, got ${JSON.stringify(node)}`);
    const cached = this.annotatingCache.get(node);
    if (cached !== void 0)
      return cached;
    const slot = { check: void 0 };
    this.annotatingCache.set(node, indirectAnnotating(slot));
    const check = this.buildAnnotating(node, this.r.baseFor(node, base));
    slot.check = check;
    this.annotatingCache.set(node, check);
    return check;
  }
  buildAnnotating(node, base) {
    const rest = {};
    let annotates = false;
    for (const k of Object.keys(node)) {
      if (ANNOTATING.has(k))
        annotates = true;
      else
        rest[k] = node[k];
    }
    const plain = this.plain(rest, base);
    const parts = [];
    if (annotates)
      this.annotatingParts(node, base, parts);
    const all = parts.length === 0 ? ignoreAnnotations(plain) : annotateAll(plain, parts);
    const own = node.unevaluatedProperties !== void 0 || node.unevaluatedItems !== void 0 ? isolateAnnotations(all) : all;
    return this.dynamic && this.r.isResource(node, base) ? scopedAnnotating(this.scope, base, own) : own;
  }
  annotatingParts(node, base, parts) {
    if (node.properties !== void 0 || node.patternProperties !== void 0 || node.additionalProperties !== void 0) {
      const props = entries(node.properties).map(([k, s]) => [k, this.check(s, base)]);
      const pats = entries(node.patternProperties).map(([p, s]) => [sharedRegex(p), this.check(s, base)]);
      const extra = node.additionalProperties === void 0 ? void 0 : this.check(node.additionalProperties, base);
      parts.push(annotateObject(props, pats, extra));
    }
    if (node.prefixItems !== void 0 || node.items !== void 0 || node.contains !== void 0) {
      const prefix = Array.isArray(node.prefixItems) ? node.prefixItems : Array.isArray(node.items) ? node.items : [];
      const rest = Array.isArray(node.items) ? node.additionalItems : node.items;
      parts.push(annotateArray(prefix.map((s) => this.check(s, base)), rest === void 0 ? void 0 : this.check(rest, base), node.contains === void 0 ? void 0 : this.check(node.contains, base), number(node.minContains) ?? 1, number(node.maxContains) ?? Number.POSITIVE_INFINITY));
    }
    if (Array.isArray(node.allOf))
      for (const s of node.allOf)
        parts.push(this.annotating(s, base));
    if (Array.isArray(node.anyOf))
      parts.push(annotateAny(node.anyOf.map((s) => this.annotating(s, base)), false));
    if (Array.isArray(node.oneOf))
      parts.push(annotateAny(node.oneOf.map((s) => this.annotating(s, base)), true));
    if (node.if !== void 0) {
      const then = node.then === void 0 ? void 0 : this.annotating(node.then, base);
      const otherwise = node.else === void 0 ? void 0 : this.annotating(node.else, base);
      parts.push(annotateIf(this.annotating(node.if, base), then, otherwise));
    }
    if (typeof node.$ref === "string")
      parts.push(this.annotatingRef(node.$ref, base));
    if (typeof node.$dynamicRef === "string")
      parts.push(this.annotatingDynamicRef(node.$dynamicRef, base));
    for (const [k, s] of entries(node.dependentSchemas))
      parts.push(annotateDependent(k, this.annotating(s, base)));
    if (node.unevaluatedProperties !== void 0) {
      parts.push(unevaluatedProperties(this.check(node.unevaluatedProperties, base)));
    }
    if (node.unevaluatedItems !== void 0)
      parts.push(unevaluatedItems(this.check(node.unevaluatedItems, base)));
  }
  annotatingRef(ref, base) {
    const target = this.r.resolve(ref, base);
    const check = this.annotating(target.node, target.base);
    return this.dynamic && target.base !== base ? scopedAnnotating(this.scope, target.base, check) : check;
  }
  annotatingDynamicRef(ref, base) {
    const resolved = this.bookended(ref, base);
    if (resolved === void 0)
      return this.annotatingRef(ref, base);
    const { initial, name } = resolved;
    const fallback = this.annotating(initial.node, initial.base);
    const lookup = this.dynamicLookup(name, (node, b) => this.annotating(node, b));
    const scope = this.scope;
    return (v, a) => {
      for (let i = 0; i < scope.length; i++) {
        const check = lookup(scope[i]);
        if (check !== null)
          return check(v, a);
      }
      return fallback(v, a);
    };
  }
};
var NEUTRAL_KEYWORDS = /* @__PURE__ */ new Set([
  "$schema",
  "$comment",
  "title",
  "description",
  "default",
  "examples",
  "deprecated",
  "readOnly",
  "writeOnly",
  "$defs",
  "definitions",
  "contentEncoding",
  "contentMediaType",
  "minContains",
  "maxContains",
  "$vocabulary"
]);
var OBJECT_EXTRAS = [
  "propertyNames",
  "minProperties",
  "maxProperties",
  "dependentRequired",
  "dependentSchemas",
  "dependencies"
];
var ANNOTATING = /* @__PURE__ */ new Set([
  "properties",
  "patternProperties",
  "additionalProperties",
  "prefixItems",
  "items",
  "additionalItems",
  "contains",
  "minContains",
  "maxContains",
  "allOf",
  "anyOf",
  "oneOf",
  "if",
  "then",
  "else",
  "$ref",
  "$dynamicRef",
  "dependentSchemas",
  "unevaluatedProperties",
  "unevaluatedItems"
]);
function constUnion(branches, exactlyOne) {
  const values = [];
  for (const branch of branches) {
    if (!isSchemaObject(branch) || !Object.hasOwn(branch, "const"))
      return void 0;
    for (const k of Object.keys(branch))
      if (k !== "const" && !NEUTRAL_KEYWORDS.has(k))
        return void 0;
    if (typeof branch.const === "object" && branch.const !== null)
      return void 0;
    if (exactlyOne && values.includes(branch.const))
      return void 0;
    values.push(branch.const);
  }
  return enumCheck(values);
}
function anyOf(checks) {
  const types = [];
  const rest = [];
  for (const check of checks) {
    const type = BARE_TYPES.get(check);
    if (type === void 0)
      rest.push(check);
    else
      types.push(type);
  }
  return types.length === 0 ? anyCheck(rest) : maskedAnyCheck(typeMask(types), rest);
}
var BARE_TYPES = new Map([...TYPE_CHECKS].map(([type, check]) => [check, type]));
function tagOf(branch, key) {
  const properties = branch.properties;
  if (branch.type !== "object" || !Array.isArray(branch.required) || !branch.required.includes(key))
    return void 0;
  const tag = isSchemaObject(properties) ? properties[key] : void 0;
  if (!isSchemaObject(tag) || !Object.hasOwn(tag, "const"))
    return void 0;
  return typeof tag.const === "object" && tag.const !== null ? void 0 : tag.const;
}
function bound(value) {
  return typeof value === "number" || typeof value === "bigint" ? value : void 0;
}
function number(value) {
  return typeof value === "number" ? value : void 0;
}
function entries(value) {
  return isSchemaObject(value) ? Object.entries(value) : [];
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/explain.js
var Explainer = class {
  c;
  schema;
  /**
   * The errors of `$ref` targets for object values, within one errors() call: a recursive union explains each branch
   * to pick the one to blame, and every branch would explain the same children again, exponentially in the depth.
   */
  memo = void 0;
  constructor(compiler2, schema) {
    this.c = compiler2;
    this.schema = schema;
    compiler2.root();
  }
  /** The errors of `value`, at least one (`value` failed the check). */
  errors(value) {
    const out = [];
    try {
      this.walk(this.schema, this.c.r.rootBase, value, "", out);
    } finally {
      this.memo = void 0;
    }
    if (out.length === 0)
      out.push({ path: "", keyword: "schema", message: "invalid" });
    return out;
  }
  ok(node, base, v) {
    return this.c.check(node, base)(v);
  }
  // For $dynamicRef schemas this check runs outside the original dynamic scope, so their errors are approximate.
  walk(node, base, v, path, out) {
    if (node === true)
      return;
    if (node === false) {
      out.push({ path, keyword: "false", message: "no value is allowed here" });
      return;
    }
    if (!isSchemaObject(node))
      return;
    const b = this.c.r.baseFor(node, base);
    if (this.ok(node, b, v))
      return;
    const start = out.length;
    const push = (keyword, message, at = path) => {
      out.push({ path: at, keyword, message });
    };
    if (this.c.draft === "7" && typeof node.$ref === "string") {
      this.walkRef(node.$ref, b, v, path, out);
      return;
    }
    if (node.type !== void 0) {
      const types = Array.isArray(node.type) ? node.type : [node.type];
      const checks = types.map((t) => (typeof t === "string" ? TYPE_CHECKS.get(t) : void 0) ?? NEVER);
      if (!checks.some((check) => check(v))) {
        push("type", `expected ${types.join(" or ")}, got ${typeName(v)}`);
        return;
      }
    }
    if (Array.isArray(node.enum) && !enumCheck(node.enum)(v))
      push("enum", `expected one of ${listValues(node.enum)}`);
    if (Object.hasOwn(node, "const") && !constCheck(node.const)(v))
      push("const", `expected ${JSON.stringify(node.const)}`);
    if (typeof v === "string" && node.type !== "bytes")
      this.walkString(node, v, push);
    if (v instanceof Uint8Array && node.type === "bytes")
      this.walkBytes(node, v, push);
    if (typeof v === "number" || typeof v === "bigint")
      this.walkNumber(node, v, push);
    if (isObject(v))
      this.walkObject(node, b, v, path, out, push);
    if (Array.isArray(v))
      this.walkArray(node, b, v, path, out, push);
    if (Array.isArray(node.allOf))
      for (const s of node.allOf)
        this.walk(s, b, v, path, out);
    if (Array.isArray(node.anyOf))
      this.walkUnion(node.anyOf, b, v, path, out, false);
    if (Array.isArray(node.oneOf))
      this.walkUnion(node.oneOf, b, v, path, out, true);
    if (node.not !== void 0 && this.ok(node.not, b, v))
      push("not", "must not match the schema in not");
    if (node.if !== void 0) {
      const branch = this.ok(node.if, b, v) ? node.then : node.else;
      if (branch !== void 0)
        this.walk(branch, b, v, path, out);
    }
    if (typeof node.$ref === "string")
      this.walkRef(node.$ref, b, v, path, out);
    if (out.length === start && (node.unevaluatedProperties !== void 0 || node.unevaluatedItems !== void 0)) {
      this.walkUnevaluated(node, b, v, path, out);
    }
    if (out.length === start && typeof node.$dynamicRef === "string") {
      push("$dynamicRef", "does not match the dynamically referenced schema");
    }
  }
  walkRef(ref, base, v, path, out) {
    const target = this.c.r.resolve(ref, base);
    if (target.node === false && this.c.r.isUnresolved(ref, base)) {
      out.push({ path, keyword: "$ref", message: `unresolved reference ${ref}` });
      return;
    }
    if (!isSchemaObject(target.node) || typeof v !== "object" || v === null) {
      this.walk(target.node, target.base, v, path, out);
      return;
    }
    this.memo ??= /* @__PURE__ */ new Map();
    let values = this.memo.get(target.node);
    const known = values?.get(v);
    if (known !== void 0 && known.path === path) {
      out.push(...known.errors);
      return;
    }
    const errors = [];
    this.walk(target.node, target.base, v, path, errors);
    if (values === void 0) {
      values = /* @__PURE__ */ new Map();
      this.memo.set(target.node, values);
    }
    values.set(v, { path, errors });
    out.push(...errors);
  }
  walkString(node, v, push) {
    const n = codePoints(v);
    if (typeof node.minLength === "number" && n < node.minLength) {
      push("minLength", `expected at least ${node.minLength} characters`);
    }
    if (typeof node.maxLength === "number" && n > node.maxLength) {
      push("maxLength", `expected at most ${node.maxLength} characters`);
    }
    if (typeof node.pattern === "string" && !sharedRegex(node.pattern).test(v)) {
      push("pattern", `expected to match ${node.pattern}`);
    }
    const formats2 = this.c.formats;
    const format = formats2 !== void 0 && typeof node.format === "string" && Object.hasOwn(formats2, node.format) ? formats2[node.format] : void 0;
    if (format !== void 0 && !format(v))
      push("format", `expected format ${node.format}`);
  }
  walkBytes(node, v, push) {
    if (typeof node.minLength === "number" && v.length < node.minLength) {
      push("minLength", `expected at least ${node.minLength} bytes`);
    }
    if (typeof node.maxLength === "number" && v.length > node.maxLength) {
      push("maxLength", `expected at most ${node.maxLength} bytes`);
    }
  }
  // Numbers and bigints alike: bounds of either kind compare with values of either kind.
  walkNumber(node, v, push) {
    const { minimum, maximum, exclusiveMinimum, exclusiveMaximum, multipleOf } = node;
    if (isBound(minimum) && v < minimum)
      push("minimum", `expected >= ${minimum}`);
    if (isBound(maximum) && v > maximum)
      push("maximum", `expected <= ${maximum}`);
    if (isBound(exclusiveMinimum) && v <= exclusiveMinimum)
      push("exclusiveMinimum", `expected > ${exclusiveMinimum}`);
    if (isBound(exclusiveMaximum) && v >= exclusiveMaximum)
      push("exclusiveMaximum", `expected < ${exclusiveMaximum}`);
    if (isBound(multipleOf) && !isMultiple(v, multipleOf))
      push("multipleOf", `expected a multiple of ${multipleOf}`);
  }
  walkObject(node, b, v, path, out, push) {
    const properties = isSchemaObject(node.properties) ? node.properties : {};
    const required = Array.isArray(node.required) ? node.required : [];
    for (const k of required) {
      if (typeof k !== "string")
        continue;
      const accepted = v[k] === void 0 && Object.hasOwn(properties, k) && this.ok(properties[k], b, void 0);
      if (!Object.hasOwn(v, k) || v[k] === void 0 && !accepted)
        push("required", "missing", pointer(path, k));
    }
    for (const k of Object.keys(properties)) {
      if (Object.hasOwn(v, k) && v[k] !== void 0)
        this.walk(properties[k], b, v[k], pointer(path, k), out);
    }
    const patterns = isSchemaObject(node.patternProperties) ? Object.entries(node.patternProperties) : [];
    for (const k of Object.keys(v)) {
      let matched = Object.hasOwn(properties, k);
      for (const [p, s] of patterns) {
        if (sharedRegex(p).test(k)) {
          matched = true;
          this.walk(s, b, v[k], pointer(path, k), out);
        }
      }
      if (!matched && node.additionalProperties !== void 0) {
        if (node.additionalProperties === false)
          push("additionalProperties", "unknown field", pointer(path, k));
        else
          this.walk(node.additionalProperties, b, v[k], pointer(path, k), out);
      }
      if (node.propertyNames !== void 0 && !this.ok(node.propertyNames, b, k)) {
        push("propertyNames", "invalid property name", pointer(path, k));
      }
    }
    const count = Object.keys(v).length;
    if (typeof node.minProperties === "number" && count < node.minProperties) {
      push("minProperties", `expected at least ${node.minProperties} properties`);
    }
    if (typeof node.maxProperties === "number" && count > node.maxProperties) {
      push("maxProperties", `expected at most ${node.maxProperties} properties`);
    }
    const dependencies = {
      ...this.c.draft === "7" || !isSchemaObject(node.dependentRequired) ? {} : node.dependentRequired,
      ...isSchemaObject(node.dependencies) ? node.dependencies : {}
    };
    for (const [k, d] of Object.entries(dependencies)) {
      if (!Object.hasOwn(v, k))
        continue;
      if (!Array.isArray(d))
        this.walk(d, b, v, path, out);
      else
        for (const r of d)
          if (!Object.hasOwn(v, r))
            push("dependentRequired", `required when ${k} is present`, pointer(path, r));
    }
    if (this.c.draft !== "7" && isSchemaObject(node.dependentSchemas)) {
      for (const [k, s] of Object.entries(node.dependentSchemas))
        if (Object.hasOwn(v, k))
          this.walk(s, b, v, path, out);
    }
  }
  walkArray(node, b, v, path, out, push) {
    let prefix = [];
    let rest;
    if (Array.isArray(node.items)) {
      prefix = node.items;
      rest = node.additionalItems;
    } else {
      if (this.c.draft !== "7" && Array.isArray(node.prefixItems))
        prefix = node.prefixItems;
      rest = node.items;
    }
    for (let i = 0; i < v.length; i++) {
      const s = i < prefix.length ? prefix[i] : rest;
      if (s !== void 0)
        this.walk(s, b, v[i], `${path}/${i}`, out);
    }
    if (typeof node.minItems === "number" && v.length < node.minItems) {
      push("minItems", `expected at least ${node.minItems} items`);
    }
    if (typeof node.maxItems === "number" && v.length > node.maxItems) {
      push("maxItems", `expected at most ${node.maxItems} items`);
    }
    if (node.uniqueItems === true && !uniqueCheck(v))
      push("uniqueItems", "expected unique items");
    if (node.contains !== void 0) {
      const draft7 = this.c.draft === "7";
      const min = draft7 || typeof node.minContains !== "number" ? 1 : node.minContains;
      const max = draft7 || typeof node.maxContains !== "number" ? Number.POSITIVE_INFINITY : node.maxContains;
      if (!containsCheck(this.c.check(node.contains, b), min, max)(v)) {
        push("contains", containsMessage(min, max));
      }
    }
  }
  walkUnion(branches, b, v, path, out, exactlyOne) {
    const matches = branches.filter((s) => this.ok(s, b, v)).length;
    if (matches === 1 || !exactlyOne && matches > 0)
      return;
    const keyword = exactlyOne ? "oneOf" : "anyOf";
    if (matches > 1) {
      out.push({ path, keyword, message: "matches more than one alternative" });
      return;
    }
    const tag = this.tagOf(branches, b);
    if (tag !== void 0 && isObject(v)) {
      const i = tag.values.indexOf(v[tag.key]);
      if (i < 0)
        out.push({
          path: pointer(path, tag.key),
          keyword,
          message: `expected one of ${listValues(tag.values)}`
        });
      else
        this.walk(branches[i], b, v, path, out);
      return;
    }
    let best;
    for (const s of branches) {
      const errors = [];
      this.walk(s, b, v, path, errors);
      if (errors.length === 0)
        continue;
      const declared = isObject(v) ? this.declaredKeys(s, b, v) : 0;
      const better = best === void 0 || declared > best.declared || declared === best.declared && errors[0].path.length > best.errors[0].path.length;
      if (better)
        best = { errors, declared };
    }
    out.push(...best?.errors ?? [{ path, keyword, message: "matches no alternative" }]);
  }
  /** How many of the keys of `v` the branch `s` (through a `$ref`) declares in `properties`. */
  declaredKeys(s, b, v) {
    const node = isSchemaObject(s) && typeof s.$ref === "string" ? this.c.r.resolve(s.$ref, this.c.r.baseFor(s, b)).node : s;
    const properties = isSchemaObject(node) && isSchemaObject(node.properties) ? node.properties : {};
    return Object.keys(v).filter((k) => Object.hasOwn(properties, k)).length;
  }
  tagOf(branches, b) {
    const resolved = branches.map((s) => isSchemaObject(s) && typeof s.$ref === "string" ? this.c.r.resolve(s.$ref, this.c.r.baseFor(s, b)).node : s);
    const first = resolved[0];
    if (!isSchemaObject(first) || !isSchemaObject(first.properties))
      return void 0;
    for (const key of Object.keys(first.properties)) {
      const values = resolved.map((s) => {
        const tag = isSchemaObject(s) && isSchemaObject(s.properties) ? s.properties[key] : void 0;
        return isSchemaObject(tag) ? tag.const : void 0;
      });
      const primitive = values.every((x) => x !== void 0 && (typeof x !== "object" || x === null));
      if (primitive && new Set(values).size === values.length)
        return { key, values };
    }
    return void 0;
  }
  walkUnevaluated(node, b, v, path, out) {
    const { unevaluatedProperties: unevaluatedProperties2, unevaluatedItems: unevaluatedItems2, $id: _id, ...rest } = node;
    const a = newAnnotations();
    this.c.annotating(rest, b)(v, a);
    if (isObject(v) && unevaluatedProperties2 !== void 0 && !a.allProps) {
      for (const k of Object.keys(v)) {
        if (a.props?.has(k))
          continue;
        if (unevaluatedProperties2 === false) {
          out.push({ path: pointer(path, k), keyword: "unevaluatedProperties", message: "unknown field" });
        } else
          this.walk(unevaluatedProperties2, b, v[k], pointer(path, k), out);
      }
    }
    if (Array.isArray(v) && unevaluatedItems2 !== void 0 && !a.allItems) {
      for (let i = a.items; i < v.length; i++) {
        if (a.indexes?.has(i))
          continue;
        if (unevaluatedItems2 === false) {
          out.push({ path: `${path}/${i}`, keyword: "unevaluatedItems", message: "unexpected item" });
        } else
          this.walk(unevaluatedItems2, b, v[i], `${path}/${i}`, out);
      }
    }
  }
};
var LISTED_VALUES = 20;
function listValues(values) {
  if (values.length <= LISTED_VALUES)
    return JSON.stringify(values);
  const listed = JSON.stringify(values.slice(0, LISTED_VALUES));
  return `${listed.slice(0, -1)}, ... and ${values.length - LISTED_VALUES} more]`;
}
function containsMessage(min, max) {
  if (max === Number.POSITIVE_INFINITY)
    return `expected at least ${min} matching ${min === 1 ? "item" : "items"}`;
  if (min === 0)
    return `expected at most ${max} matching ${max === 1 ? "item" : "items"}`;
  return `expected between ${min} and ${max} matching items`;
}
function isBound(value) {
  return typeof value === "number" || typeof value === "bigint";
}
function pointer(path, key) {
  return `${path}/${String(key).replace(/~/g, "~0").replace(/\//g, "~1")}`;
}
function typeName(v) {
  if (v === null)
    return "null";
  if (Array.isArray(v))
    return "array";
  if (v instanceof Uint8Array)
    return "bytes";
  if (typeof v === "bigint")
    return "bigint";
  if (typeof v === "number" && Number.isInteger(v))
    return "integer";
  if (typeof v === "number" && !Number.isFinite(v))
    return String(v);
  return typeof v;
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/validator.js
function compile(schema, options = NO_OPTIONS) {
  const check = compileCheck(schema, options);
  return options.coerce === true ? new CoercingValidator(schema, options, check) : new Validator(schema, options, check);
}
var NO_OPTIONS = Object.freeze({});
var Validator = class {
  /** Whether `value` is valid. A plain function: it may be passed around without its validator. */
  check;
  schema;
  options;
  explainer = void 0;
  constructor(schema, options, check) {
    this.check = check;
    this.schema = schema;
    this.options = options;
  }
  /**
   * Why `value` is invalid: one error per failing keyword, `[]` when it is valid. Built on the first failure and
   * kept, so a validator whose values always pass never pays for it.
   */
  errors(value) {
    if (this.check(value))
      return [];
    this.explainer ??= new Explainer(compiler(this.schema, this.options), this.schema);
    return this.explainer.errors(value);
  }
  /**
   * `value` itself when it is valid, else its errors: check() and errors() in one result, without coercion.
   *
   * Not TypeBox's `Value.Parse`, which also clones, fills defaults, converts and strips undeclared properties before
   * it checks. This only checks: the strict replacement where `Value.Parse` is used to validate (its other steps
   * change nothing for a valid value of a schema without defaults or extra properties). Use `parse()` with
   * `coerce: true` for conversion.
   */
  validate(value) {
    return this.check(value) ? { ok: true, value } : { ok: false, errors: this.errors(value) };
  }
};
var CoercingValidator = class extends Validator {
  coercer = void 0;
  /**
   * `value` coerced towards the schema: numeric strings to numbers, `"true"` to `true`, a single value to a one-item
   * array, an optional `null` dropped, the first union branch the value converts to (the README lists every rule).
   * Only the changed paths are copied; `value` comes back itself when nothing changes, and is never modified. Values
   * that cannot be coerced stay as they are. The rules are built on the first call.
   */
  coerce(value) {
    this.coercer ??= new Coercer(compiler(this.schema, this.options), this.schema);
    return this.coercer.coerce(value);
  }
  /** Coerces `value`, then checks it: the coerced value when it is valid, else its errors. */
  parse(value) {
    return this.validate(this.coerce(value));
  }
};
function compileCheck(schema, options) {
  return compiler(schema, options).root();
}
function compiler(schema, options) {
  const plain = new Compiler(schema, options, false);
  try {
    plain.root();
    return plain;
  } catch (error) {
    if (error !== RESTART)
      throw error;
    return new Compiler(schema, options, true);
  }
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/formats/typebox/date.js
var DAYS = [0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
var DATE = /^(\d\d\d\d)-(\d\d)-(\d\d)$/;
function IsLeapYear(year) {
  return year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
}
function IsDate(value) {
  const matches = DATE.exec(value);
  if (!matches)
    return false;
  const year = +matches[1];
  const month = +matches[2];
  const day = +matches[3];
  return month >= 1 && month <= 12 && day >= 1 && day <= (month === 2 && IsLeapYear(year) ? 29 : DAYS[month]);
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/formats/typebox/time.js
var TIME = /^(\d\d):(\d\d):(\d\d)(?:\.\d+)?(?:([Zz])|([+-])(\d\d):(\d\d))?$/;
function IsTime(value, strictTimeZone = true) {
  const matches = TIME.exec(value);
  if (!matches)
    return false;
  if (strictTimeZone && !matches[4] && !matches[5])
    return false;
  const hr = +matches[1];
  const min = +matches[2];
  const sec = +matches[3];
  if (hr > 23 || min > 59 || sec > 60)
    return false;
  if (matches[5]) {
    const tzH2 = +matches[6];
    const tzM2 = +matches[7];
    if (tzH2 > 23 || tzM2 > 59)
      return false;
  }
  if (sec < 60)
    return true;
  const tzSign = matches[5] === "-" ? -1 : 1;
  const tzH = +(matches[6] || 0);
  const tzM = +(matches[7] || 0);
  const totalUtcMin = hr * 60 + min - tzSign * (tzH * 60 + tzM);
  return (totalUtcMin % 1440 + 1440) % 1440 === 1439;
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/formats/typebox/date_time.js
function IsDateTime(value) {
  const dateTime = value.split(/T/i);
  return dateTime.length === 2 && IsDate(dateTime[0]) && IsTime(dateTime[1]);
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/formats/typebox/duration.js
var Duration = /^P((\d+Y(\d+M(\d+D)?)?|\d+M(\d+D)?|\d+D)(T(\d+H(\d+M(\d+S)?)?|\d+M(\d+S)?|\d+S))?|T(\d+H(\d+M(\d+S)?)?|\d+M(\d+S)?|\d+S)|\d+W)$/;
function IsDuration(value) {
  return Duration.test(value);
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/formats/typebox/email.js
var Email = /^(?:[a-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*|"(?:[^"\\]|\\[\x20-\x7e])*")@(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*|\[(?:IPv6:[a-f0-9:]+|(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})\])$/i;
function IsEmail(value) {
  return Email.test(value);
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/formats/typebox/idna/pattern/pattern.js
var RE_RULE_HYPHEN_PLACEMENT = /^(?!-).*(?<!-)$/;
var RE_RULE_NOT_RESERVED_ACE = /^(?!..--)/;
var RE_ASCII_LDH = /^[a-zA-Z0-9-]*$/;
var RE_NON_ASCII = /[^\p{ASCII}]/u;
var RE_ASCII_DIGIT = /[0-9]/;
var RE_ARABIC_INDIC_DIGIT = /[\u{0660}-\u{0669}]/u;
var RE_EXT_ARABIC_INDIC_DIGIT = /[\u{06f0}-\u{06f9}]/u;
var RE_COMMON_SEPARATOR = /[\u{002e}\u{002c}\u{003a}\u{002f}]/u;
var RE_EUROPEAN_SEPARATOR = /[\u{002d}\u{002b}]/u;
var RE_MARK_NONSPACING = /\p{Mn}/u;
var RE_MARK_SPACING_COMBINING = /\p{Mc}/u;
var RE_COMBINING_MARK = /[\p{Mn}\p{Mc}\p{Me}]/u;
var RE_LETTER = /\p{L}/u;
var RE_NUMBER_DECIMAL = /\p{Nd}/u;
var RE_SCRIPT_GREEK = /\p{Script=Greek}/u;
var RE_SCRIPT_HEBREW = /\p{Script=Hebrew}/u;
var RE_SCRIPT_JAPANESE = /[\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Han}]/u;
var RE_SCRIPT_ARABIC_LETTER = /[\p{Script=Arabic}\p{Script=Syriac}\p{Script=Thaana}\p{Script=Mandaic}]/u;
var RE_VIRAMA = /[\u{094d}\u{09cd}\u{0a4d}\u{0acd}\u{0b4d}\u{0bcd}\u{0c4d}\u{0ccd}\u{0d3b}\u{0d3c}\u{0d4d}\u{0dca}\u{1b44}\u{1baa}\u{1bab}\u{a9c0}\u{11046}\u{1107f}\u{110b9}\u{11133}\u{11134}\u{111c0}\u{11235}\u{1134d}\u{11442}\u{114c2}\u{115bf}\u{1163f}\u{116b6}\u{11c3f}\u{11d44}\u{11d45}]/u;
var RE_RFC5892_DISALLOWED = /[\u{0640}\u{07fa}\u{302e}\u{302f}\u{3031}\u{3032}\u{3033}\u{3034}\u{3035}\u{303b}]/u;
var RE_CONTEXTO_EXCEPTIONS = /[\u{00b7}\u{0375}\u{05f3}\u{05f4}\u{200c}\u{200d}\u{30fb}]/u;
var RE_PVALID_EXCEPTIONS = /[\u{00df}\u{03c2}\u{06fd}\u{06fe}\u{0f0b}\u{3007}]/u;
var RE_EUROPEAN_NUMBER = new RegExp([RE_ASCII_DIGIT, RE_EXT_ARABIC_INDIC_DIGIT].map((regexp) => regexp.source).join("|"), "u");
var RE_PERMITTED_CATEGORY = new RegExp([
  RE_LETTER,
  RE_EUROPEAN_SEPARATOR,
  RE_COMMON_SEPARATOR,
  RE_NUMBER_DECIMAL,
  RE_MARK_NONSPACING,
  RE_MARK_SPACING_COMBINING,
  RE_CONTEXTO_EXCEPTIONS,
  RE_PVALID_EXCEPTIONS
].map((regexp) => regexp.source).join("|"), "u");

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/formats/typebox/idna/label/ascii.js
function IsAsciiLabel(value) {
  return RE_RULE_HYPHEN_PLACEMENT.test(value) && RE_RULE_NOT_RESERVED_ACE.test(value) && RE_ASCII_LDH.test(value);
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/formats/typebox/idna/format/puny.js
var PUNYCODE_BASE = 36;
var PUNYCODE_TMIN = 1;
var PUNYCODE_TMAX = 26;
var PUNYCODE_SKEW = 38;
var PUNYCODE_DAMP = 700;
var PUNYCODE_INITIAL_BIAS = 72;
var PUNYCODE_INITIAL_N = 128;
function ThrowDontCare() {
  throw null;
}
function IsAcePrefixed(value) {
  return value.toLowerCase().startsWith("xn--");
}
function Adapt(delta, numPoints, firstTime) {
  delta = firstTime ? Math.floor(delta / PUNYCODE_DAMP) : delta >> 1;
  delta += Math.floor(delta / numPoints);
  let k = 0;
  while (delta > (PUNYCODE_BASE - PUNYCODE_TMIN) * PUNYCODE_TMAX >> 1) {
    delta = Math.floor(delta / (PUNYCODE_BASE - PUNYCODE_TMIN));
    k += PUNYCODE_BASE;
  }
  return k + Math.floor((PUNYCODE_BASE - PUNYCODE_TMIN + 1) * delta / (delta + PUNYCODE_SKEW));
}
function Decode(value) {
  const output = [];
  let n = PUNYCODE_INITIAL_N;
  let i = 0;
  let bias = PUNYCODE_INITIAL_BIAS;
  const delimIdx = value.lastIndexOf("-");
  if (delimIdx > 0) {
    for (let j = 0; j < delimIdx; j++) {
      const cp = value.charCodeAt(j);
      if (cp >= 128)
        ThrowDontCare();
      output.push(cp);
    }
  }
  let inIdx = delimIdx < 0 ? 0 : delimIdx + 1;
  while (inIdx < value.length) {
    const oldi = i;
    let w = 1;
    let k = PUNYCODE_BASE;
    while (true) {
      if (inIdx >= value.length)
        ThrowDontCare();
      const ch = value.charCodeAt(inIdx++);
      let digit;
      if (ch >= 97 && ch <= 122)
        digit = ch - 97;
      else if (ch >= 48 && ch <= 57)
        digit = ch - 48 + 26;
      else
        ThrowDontCare();
      i += digit * w;
      const t = k <= bias ? PUNYCODE_TMIN : k >= bias + PUNYCODE_TMAX ? PUNYCODE_TMAX : k - bias;
      if (digit < t)
        break;
      w *= PUNYCODE_BASE - t;
      k += PUNYCODE_BASE;
    }
    const outLen = output.length + 1;
    bias = Adapt(i - oldi, outLen, oldi === 0);
    n += Math.floor(i / outLen);
    i %= outLen;
    output.splice(i, 0, n);
    i++;
  }
  return String.fromCodePoint(...output);
}
function DigitToChar(digit) {
  return digit < 26 ? String.fromCharCode(digit + 97) : String.fromCharCode(digit - 26 + 48);
}
var RE_REPLACE_NON_ASCII = new RegExp(RE_NON_ASCII.source, "gu");
function Encode(input) {
  const basic = input.replace(RE_REPLACE_NON_ASCII, "");
  const basicLength = basic.length;
  const result = basicLength > 0 ? [basic, "-"] : [];
  const codePoints2 = Array.from(input, (char) => char.codePointAt(0));
  let n = PUNYCODE_INITIAL_N;
  let delta = 0;
  let bias = PUNYCODE_INITIAL_BIAS;
  let handledCPCount = basicLength;
  while (handledCPCount < codePoints2.length) {
    let m = Infinity;
    for (const cp of codePoints2) {
      if (cp >= n && cp < m)
        m = cp;
    }
    delta += (m - n) * (handledCPCount + 1);
    n = m;
    for (const cp of codePoints2) {
      if (cp < n)
        delta++;
      if (cp === n) {
        let q = delta;
        for (let k = PUNYCODE_BASE; ; k += PUNYCODE_BASE) {
          const t = k <= bias ? PUNYCODE_TMIN : k >= bias + PUNYCODE_TMAX ? PUNYCODE_TMAX : k - bias;
          if (q < t)
            break;
          const digit = t + (q - t) % (PUNYCODE_BASE - t);
          result.push(DigitToChar(digit));
          q = Math.floor((q - t) / (PUNYCODE_BASE - t));
        }
        result.push(DigitToChar(q));
        bias = Adapt(delta, handledCPCount + 1, handledCPCount === basicLength);
        delta = 0;
        handledCPCount++;
      }
    }
    delta++;
    n++;
  }
  return result.join("");
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/formats/typebox/idna/format/bidi.js
var RE_RTL_ALLOWED = /^(?:R|AL|AN|EN|ES|CS|ET|ON|BN|NSM)$/;
var RE_LTR_ALLOWED = /^(?:L|EN|ES|CS|ET|ON|BN|NSM)$/;
var RE_RTL_CLASSES = /^(?:R|AL|AN)$/;
function HasBidiChars(value) {
  if (IsAcePrefixed(value)) {
    try {
      return HasRightToLeftCharacters(Decode(value.slice(4).toLowerCase()));
    } catch {
      return false;
    }
  }
  return HasRightToLeftCharacters(value);
}
function GetBidiClass(codePoint) {
  const char = String.fromCodePoint(codePoint);
  return RE_EUROPEAN_NUMBER.test(char) ? "EN" : RE_ARABIC_INDIC_DIGIT.test(char) ? "AN" : (
    // Pattern.RE_EUROPEAN_SEPARATOR.test(char) ? 'ES' : // (no-spec-coverage)
    // Pattern.RE_COMMON_SEPARATOR.test(char) ? 'CS' : // (no-spec-coverage)
    RE_MARK_NONSPACING.test(char) ? "NSM" : RE_SCRIPT_HEBREW.test(char) ? "R" : RE_SCRIPT_ARABIC_LETTER.test(char) ? "AL" : RE_LETTER.test(char) ? "L" : "ON"
  );
}
function HasRightToLeftCharacters(value) {
  for (const ch of value)
    if (RE_RTL_CLASSES.test(GetBidiClass(ch.codePointAt(0))))
      return true;
  return false;
}
function SatisfiesBidiRule(value) {
  let isRtl = false;
  let allowed = RE_LTR_ALLOWED;
  let sawEN = false;
  let sawAN = false;
  let isFirst = true;
  for (const ch of value) {
    const bidiClass = GetBidiClass(ch.codePointAt(0));
    if (isFirst) {
      if (bidiClass !== "L" && bidiClass !== "R" && bidiClass !== "AL")
        return false;
      isRtl = bidiClass === "R" || bidiClass === "AL";
      allowed = isRtl ? RE_RTL_ALLOWED : RE_LTR_ALLOWED;
      isFirst = false;
    }
    if (!allowed.test(bidiClass))
      return false;
    if (bidiClass === "EN")
      sawEN = true;
    else if (bidiClass === "AN")
      sawAN = true;
  }
  if (isRtl && sawEN && sawAN)
    return false;
  return true;
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/formats/typebox/idna/label/unicode.js
function ExceedsMaxALabelLength(value) {
  return RE_NON_ASCII.test(value) && Encode(value).length + 4 > 63;
}
function HasInvalidHyphens(chars) {
  if (chars[0] === "-" || chars[chars.length - 1] === "-")
    return true;
  return chars.slice(2).join("").startsWith("--");
}
function IsUnicodeLabel(value) {
  if (ExceedsMaxALabelLength(value))
    return false;
  if (HasRightToLeftCharacters(value) && !SatisfiesBidiRule(value))
    return false;
  const chars = [...value];
  const codePoints2 = chars.map((c) => c.codePointAt(0));
  const length = codePoints2.length;
  if (HasInvalidHyphens(chars))
    return false;
  if (RE_COMBINING_MARK.test(chars[0]))
    return false;
  let hasJapanese = false;
  for (let i = 0; i < length; i++) {
    const codePoint = codePoints2[i];
    const char = chars[i];
    if (RE_RFC5892_DISALLOWED.test(char))
      return false;
    if (!RE_PERMITTED_CATEGORY.test(char))
      return false;
    if (RE_SCRIPT_JAPANESE.test(char))
      hasJapanese = true;
    const prev = codePoints2[i - 1], next = codePoints2[i + 1];
    switch (codePoint) {
      case 183:
        if (prev !== 108 || next !== 108)
          return false;
        break;
      // MIDDLE DOT (Catalan)
      case 885:
        if (!next || !RE_SCRIPT_GREEK.test(chars[i + 1]))
          return false;
        break;
      // Greek KERAIA
      case 1523:
      case 1524:
        if (!prev || !RE_SCRIPT_HEBREW.test(chars[i - 1]))
          return false;
        break;
      // Hebrew GERESH
      case 8204:
        if (!prev || prev < 128 && !RE_VIRAMA.test(chars[i - 1]))
          return false;
        break;
      case 8205:
        if (!prev || !RE_VIRAMA.test(chars[i - 1]))
          return false;
        break;
      case 12539:
        break;
    }
  }
  if (value.includes("\u30FB") && !hasJapanese)
    return false;
  return true;
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/formats/typebox/idna/label/puny.js
function IsPunyLabel(value) {
  if (!IsAcePrefixed(value))
    return false;
  try {
    const body = value.slice(4).toLowerCase();
    if (body.lastIndexOf("-") === 0)
      return false;
    const decoded = Decode(body);
    if (!RE_NON_ASCII.test(decoded))
      return false;
    return IsUnicodeLabel(decoded);
  } catch {
    return false;
  }
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/formats/typebox/idna/hostname.js
function IsValidLabelLength(value) {
  return value.length > 0 && value.length <= 63;
}
function IsLabel(value) {
  return IsValidLabelLength(value) && (IsPunyLabel(value) || IsAsciiLabel(value));
}
function IsHostname(value) {
  if (value.length === 0 || value.length > 253)
    return false;
  if (value.charCodeAt(value.length - 1) === 46)
    return false;
  return value.split(".").every((label) => IsLabel(label));
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/formats/typebox/idna/idn-hostname.js
function IsValidLabelLength2(value) {
  return value.length > 0 && value.length <= 63;
}
function IsLabel2(value) {
  return IsValidLabelLength2(value) && (IsPunyLabel(value) || IsUnicodeLabel(value));
}
function NormalizeHostname(value) {
  return value.replace(/[\uff01-\uff5e]/g, (char) => String.fromCharCode(char.charCodeAt(0) - 65248)).normalize("NFC").replace(/[\u00ad\u034f\u180b-\u180d\u200b\ufe00-\ufe0f\u{e0100}-\u{e01ef}]/gu, "").replace(/[\u002E\u3002\uFF0E\uFF61]/g, ".");
}
function IsIdnHostname(value) {
  if (value.length === 0 || value.includes(" "))
    return false;
  const normalized = NormalizeHostname(value);
  if (normalized.length > 253)
    return false;
  const labels = normalized.split(".");
  const hasBidiChars = labels.some((label) => HasBidiChars(label));
  return labels.every((label) => IsLabel2(label) && (!hasBidiChars || SatisfiesBidiRule(label)));
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/formats/typebox/hostname.js
function IsHostname2(value) {
  return IsHostname(value);
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/formats/typebox/idn_email.js
var IdnEmail = /^(?:[A-Za-z0-9!#$%&'*+/=?^_`{|}~\u{0080}-\u{10FFFF}-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~\u{0080}-\u{10FFFF}-]+)*|"(?:[^"\\]|\\.)*")@[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,62})(?<!-)(?:\.[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,62})(?<!-))*$/iu;
function IsIdnEmail(value) {
  return IdnEmail.test(value.normalize("NFC"));
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/formats/typebox/idn_hostname.js
function IsIdnHostname2(value) {
  return IsIdnHostname(value);
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/formats/typebox/ipv4.js
var IPv4 = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
function IsIPv4(value) {
  return IPv4.test(value);
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/formats/typebox/ipv6.js
var IPv6 = /^(?:(?:(?:[0-9a-f]{1,4}:){6}|::(?:[0-9a-f]{1,4}:){5}|(?:[0-9a-f]{1,4})?::(?:[0-9a-f]{1,4}:){4}|(?:(?:[0-9a-f]{1,4}:)?[0-9a-f]{1,4})?::(?:[0-9a-f]{1,4}:){3}|(?:(?:[0-9a-f]{1,4}:){0,2}[0-9a-f]{1,4})?::(?:[0-9a-f]{1,4}:){2}|(?:(?:[0-9a-f]{1,4}:){0,3}[0-9a-f]{1,4})?::[0-9a-f]{1,4}:|(?:(?:[0-9a-f]{1,4}:){0,4}[0-9a-f]{1,4})?::)(?:[0-9a-f]{1,4}:[0-9a-f]{1,4}|(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))|(?:(?:[0-9a-f]{1,4}:){0,5}[0-9a-f]{1,4})?::[0-9a-f]{1,4}|(?:(?:[0-9a-f]{1,4}:){0,6}[0-9a-f]{1,4})?::)$/i;
function IsIPv6(value) {
  return IPv6.test(value);
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/formats/typebox/iri.js
var IpvFutureMatchMaxLength = 2048;
var IpvFutureMatch = /\[[vV][0-9a-fA-F]+\.[^\]]+\]/;
var InvalidIriChars = /[\x00-\x20<>^`{|}\\]/;
var InvalidPercentEncoding = /%(?![0-9a-fA-F]{2})/;
function NarrowIpvFuture(value) {
  return value.length < IpvFutureMatchMaxLength ? value.replace(IpvFutureMatch, "[::1]") : value;
}
function IsIri(value) {
  if (InvalidIriChars.test(value))
    return false;
  if (InvalidPercentEncoding.test(value))
    return false;
  return URL.canParse(NarrowIpvFuture(value));
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/formats/typebox/iri_reference.js
var InvalidIriChars2 = /[\x00-\x20\x7F\\]|%(?![0-9a-fA-F]{2})/;
var MalformedScheme = /^[a-zA-Z][a-zA-Z0-9+\-.]*\/\//;
function IsIriReference(value) {
  return !InvalidIriChars2.test(value) && !MalformedScheme.test(value) && URL.canParse(value, "http://example.com");
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/formats/typebox/json_pointer.js
var JsonPointer = /^(?:\/(?:[^~/]|~0|~1)*)*$/;
function IsJsonPointer(value) {
  return JsonPointer.test(value);
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/formats/typebox/json_pointer_uri_fragment.js
var JsonPointerUriFragment = /^#(?:\/(?:[a-z0-9_\-.!$&'()*+,;:=@]|%[0-9a-f]{2}|~0|~1)*)*$/i;
function IsJsonPointerUriFragment(value) {
  return JsonPointerUriFragment.test(value);
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/formats/typebox/regex.js
function IsRegex(value) {
  try {
    new RegExp(value, "u");
    return true;
  } catch {
    return false;
  }
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/formats/typebox/relative_json_pointer.js
var RelativeJsonPointer = /^(?:0|[1-9][0-9]*)(?:#|(?:\/(?:[^~/]|~0|~1)*)*)$/;
function IsRelativeJsonPointer(value) {
  return RelativeJsonPointer.test(value);
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/formats/typebox/uri.js
var Uri = /^[a-z][a-z0-9+\-.]*:(?:\/\/(?:(?:[-a-z0-9._~!$&'()*+,;=:]|%[0-9a-f]{2})*@)?(?:\[(?:(?:(?:[\da-f]{1,4}:){6}(?:[\da-f]{1,4}:[\da-f]{1,4}|(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))|::(?:[\da-f]{1,4}:){5}(?:[\da-f]{1,4}:[\da-f]{1,4}|(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))|(?:[\da-f]{1,4})?::(?:[\da-f]{1,4}:){4}(?:[\da-f]{1,4}:[\da-f]{1,4}|(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))|(?:(?:[\da-f]{1,4}:){0,1}[\da-f]{1,4})?::(?:[\da-f]{1,4}:){3}(?:[\da-f]{1,4}:[\da-f]{1,4}|(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))|(?:(?:[\da-f]{1,4}:){0,2}[\da-f]{1,4})?::(?:[\da-f]{1,4}:){2}(?:[\da-f]{1,4}:[\da-f]{1,4}|(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))|(?:(?:[\da-f]{1,4}:){0,3}[\da-f]{1,4})?::[\da-f]{1,4}:(?:[\da-f]{1,4}:[\da-f]{1,4}|(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))|(?:(?:[\da-f]{1,4}:){0,4}[\da-f]{1,4})?::(?:[\da-f]{1,4}:[\da-f]{1,4}|(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))|(?:(?:[\da-f]{1,4}:){0,5}[\da-f]{1,4})?::[\da-f]{1,4}|(?:(?:[\da-f]{1,4}:){0,6}[\da-f]{1,4})?::)|v[0-9a-f]+\.[-a-z0-9._~!$&'()*+,;=:]+)\]|(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)|(?:[-a-z0-9._~!$&'()*+,;=]|%[0-9a-f]{2})*)(?::\d*)?(?:\/(?:[-a-z0-9._~!$&'()*+,;=:@]|%[0-9a-f]{2})*)*|\/(?:(?:[-a-z0-9._~!$&'()*+,;=:@]|%[0-9a-f]{2})+(?:\/(?:[-a-z0-9._~!$&'()*+,;=:@]|%[0-9a-f]{2})*)*)?|(?:[-a-z0-9._~!$&'()*+,;=:@]|%[0-9a-f]{2})+(?:\/(?:[-a-z0-9._~!$&'()*+,;=:@]|%[0-9a-f]{2})*)*)?(?:\?(?:[-a-z0-9._~!$&'()*+,;=:@/?]|%[0-9a-f]{2})*)?(?:#(?:[-a-z0-9._~!$&'()*+,;=:@/?]|%[0-9a-f]{2})*)?$/i;
function IsUri(value) {
  return Uri.test(value);
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/formats/typebox/uri_reference.js
var UriReference = /^(?:[a-z][a-z0-9+\-.]*:(?:\/\/(?:(?:[-a-z0-9._~!$&'()*+,;=:]|%[0-9a-f]{2})*@)?(?:\[(?:(?:(?:[\da-f]{1,4}:){6}(?:[\da-f]{1,4}:[\da-f]{1,4}|(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))|::(?:[\da-f]{1,4}:){5}(?:[\da-f]{1,4}:[\da-f]{1,4}|(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))|(?:[\da-f]{1,4})?::(?:[\da-f]{1,4}:){4}(?:[\da-f]{1,4}:[\da-f]{1,4}|(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))|(?:(?:[\da-f]{1,4}:){0,1}[\da-f]{1,4})?::(?:[\da-f]{1,4}:){3}(?:[\da-f]{1,4}:[\da-f]{1,4}|(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))|(?:(?:[\da-f]{1,4}:){0,2}[\da-f]{1,4})?::(?:[\da-f]{1,4}:){2}(?:[\da-f]{1,4}:[\da-f]{1,4}|(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))|(?:(?:[\da-f]{1,4}:){0,3}[\da-f]{1,4})?::[\da-f]{1,4}:(?:[\da-f]{1,4}:[\da-f]{1,4}|(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))|(?:(?:[\da-f]{1,4}:){0,4}[\da-f]{1,4})?::(?:[\da-f]{1,4}:[\da-f]{1,4}|(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))|(?:(?:[\da-f]{1,4}:){0,5}[\da-f]{1,4})?::[\da-f]{1,4}|(?:(?:[\da-f]{1,4}:){0,6}[\da-f]{1,4})?::)|v[0-9a-f]+\.[-a-z0-9._~!$&'()*+,;=:]+)\]|(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)|(?:[-a-z0-9._~!$&'()*+,;=]|%[0-9a-f]{2})*)(?::\d*)?(?:\/(?:[-a-z0-9._~!$&'()*+,;=:@]|%[0-9a-f]{2})*)*|\/(?:(?:[-a-z0-9._~!$&'()*+,;=:@]|%[0-9a-f]{2})+(?:\/(?:[-a-z0-9._~!$&'()*+,;=:@]|%[0-9a-f]{2})*)*)?|(?:[-a-z0-9._~!$&'()*+,;=:@]|%[0-9a-f]{2})+(?:\/(?:[-a-z0-9._~!$&'()*+,;=:@]|%[0-9a-f]{2})*)*)?|(?:\/\/(?:(?:[-a-z0-9._~!$&'()*+,;=:]|%[0-9a-f]{2})*@)?(?:\[(?:(?:(?:[\da-f]{1,4}:){6}(?:[\da-f]{1,4}:[\da-f]{1,4}|(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))|::(?:[\da-f]{1,4}:){5}(?:[\da-f]{1,4}:[\da-f]{1,4}|(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))|(?:[\da-f]{1,4})?::(?:[\da-f]{1,4}:){4}(?:[\da-f]{1,4}:[\da-f]{1,4}|(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))|(?:(?:[\da-f]{1,4}:){0,1}[\da-f]{1,4})?::(?:[\da-f]{1,4}:){3}(?:[\da-f]{1,4}:[\da-f]{1,4}|(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))|(?:(?:[\da-f]{1,4}:){0,2}[\da-f]{1,4})?::(?:[\da-f]{1,4}:){2}(?:[\da-f]{1,4}:[\da-f]{1,4}|(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))|(?:(?:[\da-f]{1,4}:){0,3}[\da-f]{1,4})?::[\da-f]{1,4}:(?:[\da-f]{1,4}:[\da-f]{1,4}|(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))|(?:(?:[\da-f]{1,4}:){0,4}[\da-f]{1,4})?::(?:[\da-f]{1,4}:[\da-f]{1,4}|(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))|(?:(?:[\da-f]{1,4}:){0,5}[\da-f]{1,4})?::[\da-f]{1,4}|(?:(?:[\da-f]{1,4}:){0,6}[\da-f]{1,4})?::)|v[0-9a-f]+\.[-a-z0-9._~!$&'()*+,;=:]+)\]|(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)|(?:[-a-z0-9._~!$&'()*+,;=]|%[0-9a-f]{2})*)(?::\d*)?(?:\/(?:[-a-z0-9._~!$&'()*+,;=:@]|%[0-9a-f]{2})*)*|\/(?:(?:[-a-z0-9._~!$&'()*+,;=:@]|%[0-9a-f]{2})+(?:\/(?:[-a-z0-9._~!$&'()*+,;=:@]|%[0-9a-f]{2})*)*)?|(?:[-a-z0-9._~!$&'()*+,;=@]|%[0-9a-f]{2})+(?:\/(?:[-a-z0-9._~!$&'()*+,;=:@]|%[0-9a-f]{2})*)*)?)(?:\?(?:[-a-z0-9._~!$&'()*+,;=:@/?]|%[0-9a-f]{2})*)?(?:#(?:[-a-z0-9._~!$&'()*+,;=:@/?]|%[0-9a-f]{2})*)?$/i;
function IsUriReference(value) {
  return UriReference.test(value);
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/formats/typebox/uri_template.js
var UriTemplate = /^(?:(?:[^\x00-\x20"<>%\\^`{|}\x7f]|%[0-9a-f]{2})|\{[+#./;?&=,!@|]?(?:[a-z0-9_]|%[0-9a-f]{2})+(?:\.(?:[a-z0-9_]|%[0-9a-f]{2})+)*(?::[1-9]\d{0,3}|\*)?(?:,(?:[a-z0-9_]|%[0-9a-f]{2})+(?:\.(?:[a-z0-9_]|%[0-9a-f]{2})+)*(?::[1-9]\d{0,3}|\*)?)*\})*$/i;
function IsUriTemplate(value) {
  return UriTemplate.test(value);
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/formats/typebox/url.js
function IsUrl(value) {
  return URL.canParse(value);
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/formats/typebox/uuid.js
var Uuid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i;
function IsUuid(value) {
  return Uuid.test(value);
}

// node_modules/.pnpm/@earendil-works+pi-schema@1.8.0/node_modules/@earendil-works/pi-schema/dist/formats/index.js
var formats = Object.freeze({
  date: IsDate,
  "date-time": IsDateTime,
  duration: IsDuration,
  email: IsEmail,
  hostname: IsHostname2,
  "idn-email": IsIdnEmail,
  "idn-hostname": IsIdnHostname2,
  ipv4: IsIPv4,
  ipv6: IsIPv6,
  iri: IsIri,
  "iri-reference": IsIriReference,
  "json-pointer": IsJsonPointer,
  "json-pointer-uri-fragment": IsJsonPointerUriFragment,
  regex: IsRegex,
  "relative-json-pointer": IsRelativeJsonPointer,
  time: IsTime,
  uri: IsUri,
  "uri-reference": IsUriReference,
  "uri-template": IsUriTemplate,
  url: IsUrl,
  uuid: IsUuid
});

// node_modules/.pnpm/@earendil-works+pi-ai@1.8.0_@smithy+signature-v4@5.7.3_google-auth-library@10.9.1_undici@7.30.2_ws@8.23.1/node_modules/@earendil-works/pi-ai/dist/utils/validation.js
var validatorCache = /* @__PURE__ */ new WeakMap();
function getValidator(schema) {
  const cached = validatorCache.get(schema);
  if (cached) {
    return cached;
  }
  const validator = compile(schema, { formats, coerce: true, unresolvedRefs: "reject" });
  validatorCache.set(schema, validator);
  return validator;
}
function formatValidationPath(pointer2) {
  if (pointer2 === "")
    return "root";
  return pointer2.slice(1).split("/").map((segment) => segment.replace(/~1/g, "/").replace(/~0/g, "~")).join(".");
}
function validateToolArguments(tool, toolCall) {
  if (toolCall.argumentsError) {
    throw new Error(`Invalid arguments for tool "${toolCall.name}": ${toolCall.argumentsError}`);
  }
  const result = getValidator(tool.parameters).parse(structuredClone(toolCall.arguments));
  if (result.ok) {
    return result.value;
  }
  const errors = result.errors.map((error) => `  - ${formatValidationPath(error.path)}: ${error.message}`).join("\n");
  const errorMessage = `Validation failed for tool "${toolCall.name}":
${errors}

Received arguments:
${JSON.stringify(toolCall.arguments, null, 2)}`;
  throw new Error(errorMessage);
}

// node_modules/.pnpm/@earendil-works+pi-agent-core@1.8.0_@smithy+signature-v4@5.7.3_google-auth-library@10.9.1_undici@7.30.2_ws@8.23.1/node_modules/@earendil-works/pi-agent-core/dist/stream-fn.js
var defaultStreamFn;
function getDefaultStreamFn() {
  if (!defaultStreamFn) {
    throw new Error("No default stream function configured. Pass streamFn explicitly or call setDefaultStreamFn().");
  }
  return defaultStreamFn;
}

// node_modules/.pnpm/@earendil-works+pi-agent-core@1.8.0_@smithy+signature-v4@5.7.3_google-auth-library@10.9.1_undici@7.30.2_ws@8.23.1/node_modules/@earendil-works/pi-agent-core/dist/agent-loop.js
var DEFAULT_AGENT_IDENTITY = { attribution: PI_ATTRIBUTION };
async function runAgentLoop(prompts, context, config, emit, signal, streamFn) {
  const initialMessages = declareToolChanges(context, prompts);
  const newMessages = [...initialMessages];
  const currentContext = {
    ...context,
    messages: [...context.messages, ...initialMessages]
  };
  await emit({ type: "agent_start" });
  await emit({ type: "turn_start" });
  for (const message of initialMessages) {
    await emit({ type: "message_start", message });
    await emit({ type: "message_end", message });
  }
  await runLoop(currentContext, newMessages, config, signal, emit, streamFn ?? getDefaultStreamFn());
  return newMessages;
}
async function runAgentLoopContinue(context, config, emit, signal, streamFn) {
  if (context.messages.length === 0) {
    throw new Error("Cannot continue: no messages in context");
  }
  if (context.messages[context.messages.length - 1].role === "assistant") {
    throw new Error("Cannot continue from message role: assistant");
  }
  const newMessages = [];
  const currentContext = { ...context };
  await emit({ type: "agent_start" });
  await emit({ type: "turn_start" });
  await runLoop(currentContext, newMessages, config, signal, emit, streamFn ?? getDefaultStreamFn());
  return newMessages;
}
async function runLoop(initialContext, newMessages, initialConfig, signal, emit, streamFunction) {
  let currentContext = initialContext;
  let config = initialConfig;
  let lastCompletedTurn;
  let explicitContinuation = false;
  let pendingMessages = await config.getSteeringMessages?.() || [];
  while (true) {
    let hasMoreToolCalls = true;
    while (hasMoreToolCalls || pendingMessages.length > 0) {
      let preparedMessages = [];
      if (lastCompletedTurn) {
        const nextTurnSnapshot = await config.prepareNextTurn?.(lastCompletedTurn);
        if (nextTurnSnapshot) {
          currentContext = nextTurnSnapshot.context ?? currentContext;
          preparedMessages = nextTurnSnapshot.messages ?? [];
          config = {
            ...config,
            model: nextTurnSnapshot.model ?? config.model,
            reasoning: nextTurnSnapshot.thinkingLevel === void 0 ? config.reasoning : nextTurnSnapshot.thinkingLevel === "off" ? void 0 : nextTurnSnapshot.thinkingLevel
          };
        }
        if (pendingMessages.length === 0) {
          pendingMessages = await config.getSteeringMessages?.() || [];
        }
        await emit({ type: "turn_start" });
      }
      for (const message2 of declareToolChanges(currentContext, [...preparedMessages, ...pendingMessages])) {
        await emit({ type: "message_start", message: message2 });
        await emit({ type: "message_end", message: message2 });
        currentContext.messages.push(message2);
        newMessages.push(message2);
      }
      pendingMessages = [];
      const requestUpdate = await config.prepareRequest?.({
        context: currentContext,
        model: config.model,
        thinkingLevel: config.reasoning ?? "off"
      }, signal);
      if (requestUpdate) {
        currentContext = requestUpdate.context ?? currentContext;
        config = {
          ...config,
          model: requestUpdate.model ?? config.model,
          reasoning: requestUpdate.thinkingLevel === void 0 ? config.reasoning : requestUpdate.thinkingLevel === "off" ? void 0 : requestUpdate.thinkingLevel
        };
      }
      const message = await streamAssistantResponse(currentContext, config, signal, emit, streamFunction);
      newMessages.push(message);
      if (message.stopReason === "error" || message.stopReason === "aborted") {
        lastCompletedTurn = {
          message,
          toolResults: [],
          context: currentContext,
          newMessages
        };
        await config.finishTurn?.(lastCompletedTurn, signal);
        await emit({ type: "turn_end", message, toolResults: [] });
        await emit({ type: "agent_end", messages: newMessages });
        return;
      }
      const toolCalls = message.content.filter((c) => c.type === "toolCall");
      const toolResults = [];
      hasMoreToolCalls = false;
      if (toolCalls.length > 0) {
        const executedToolBatch = message.stopReason === "length" ? await failToolCallsFromTruncatedMessage(toolCalls, emit) : await executeToolCalls(currentContext, message, config, signal, emit);
        toolResults.push(...executedToolBatch.messages);
        hasMoreToolCalls = !executedToolBatch.terminate;
        for (const result of toolResults) {
          currentContext.messages.push(result);
          newMessages.push(result);
        }
      }
      lastCompletedTurn = {
        message,
        toolResults,
        context: currentContext,
        newMessages
      };
      const decision = await config.finishTurn?.(lastCompletedTurn, signal);
      await emit({ type: "turn_end", message, toolResults });
      if (decision?.action === "end") {
        await emit({ type: "agent_end", messages: newMessages });
        return;
      }
      explicitContinuation = decision?.action === "continue";
      pendingMessages = await config.getSteeringMessages?.() || [];
      if (hasMoreToolCalls || pendingMessages.length > 0) {
        explicitContinuation = false;
      }
    }
    const followUpMessages = await config.getFollowUpMessages?.() || [];
    if (followUpMessages.length > 0) {
      explicitContinuation = false;
      pendingMessages = followUpMessages;
      continue;
    }
    if (explicitContinuation) {
      explicitContinuation = false;
      continue;
    }
    break;
  }
  await emit({ type: "agent_end", messages: newMessages });
}
function declareToolChanges(context, pendingMessages) {
  let systemIndex = -1;
  for (let i = pendingMessages.length - 1; i >= 0; i--) {
    if (pendingMessages[i].role === "system") {
      systemIndex = i;
      break;
    }
  }
  const pending = pendingMessages[systemIndex];
  const baseline = pending ? pendingMessages.map((message, index2) => index2 === systemIndex ? withToolChanges(pending, NO_CHANGES) : message) : pendingMessages;
  const changes = getToolStateChanges(getCurrentTools([...context.messages, ...baseline]), (context.tools ?? []).map(toToolDeclaration));
  const unchanged = changes.toolsAdded.length === 0 && changes.toolsRemoved.length === 0;
  if (pending) {
    if (unchanged && !pending.toolsAdded?.length && !pending.toolsRemoved?.length)
      return pendingMessages;
    return baseline.map((message, index2) => index2 === systemIndex ? withToolChanges(pending, changes) : message);
  }
  if (unchanged)
    return pendingMessages;
  const update = withToolChanges({ role: "system", content: "", timestamp: Date.now() }, changes);
  const insertIndex = pendingMessages.findIndex((message) => message.role !== "system");
  const index = insertIndex === -1 ? pendingMessages.length : insertIndex;
  return [...pendingMessages.slice(0, index), update, ...pendingMessages.slice(index)];
}
var NO_CHANGES = { toolsAdded: [], toolsRemoved: [] };
function withToolChanges(message, { toolsAdded, toolsRemoved }) {
  const { toolsAdded: _added, toolsRemoved: _removed, ...rest } = message;
  return {
    ...rest,
    ...toolsAdded.length > 0 ? { toolsAdded } : {},
    ...toolsRemoved.length > 0 ? { toolsRemoved } : {}
  };
}
async function streamAssistantResponse(context, config, signal, emit, streamFunction) {
  let messages = context.messages;
  if (config.transformContext) {
    messages = await config.transformContext(messages, signal);
  }
  const llmMessages = await config.convertToLlm(messages);
  const llmContext = normalizeContext({ messages: llmMessages });
  const resolvedApiKey = (config.getApiKey ? await config.getApiKey(config.model.provider) : void 0) || config.apiKey;
  const response = await streamFunction(config.model, llmContext, {
    ...config,
    apiKey: resolvedApiKey,
    identity: mergeClientIdentity(DEFAULT_AGENT_IDENTITY, config.identity),
    signal
  });
  const result = async () => Object.assign(await response.result(), { thinkingLevel: config.reasoning ?? "off" });
  let partialMessage = null;
  let addedPartial = false;
  for await (const event of response) {
    switch (event.type) {
      case "start":
        partialMessage = event.partial;
        context.messages.push(partialMessage);
        addedPartial = true;
        await emit({ type: "message_start", message: { ...partialMessage } });
        break;
      case "text_start":
      case "text_delta":
      case "text_end":
      case "thinking_start":
      case "thinking_delta":
      case "thinking_end":
      case "toolcall_start":
      case "toolcall_delta":
      case "toolcall_end":
        if (partialMessage) {
          partialMessage = event.partial;
          context.messages[context.messages.length - 1] = partialMessage;
          await emit({
            type: "message_update",
            assistantMessageEvent: event,
            message: { ...partialMessage }
          });
        }
        break;
      case "done":
      case "error": {
        const finalMessage2 = await result();
        if (addedPartial) {
          context.messages[context.messages.length - 1] = finalMessage2;
        } else {
          context.messages.push(finalMessage2);
        }
        if (!addedPartial) {
          await emit({ type: "message_start", message: { ...finalMessage2 } });
        }
        await emit({ type: "message_end", message: finalMessage2 });
        return finalMessage2;
      }
    }
  }
  const finalMessage = await result();
  if (addedPartial) {
    context.messages[context.messages.length - 1] = finalMessage;
  } else {
    context.messages.push(finalMessage);
    await emit({ type: "message_start", message: { ...finalMessage } });
  }
  await emit({ type: "message_end", message: finalMessage });
  return finalMessage;
}
async function failToolCallsFromTruncatedMessage(toolCalls, emit) {
  const messages = [];
  for (const toolCall of toolCalls) {
    await emit({
      type: "tool_execution_start",
      toolCallId: toolCall.id,
      toolName: toolCall.name,
      args: toolCall.arguments
    });
    const finalized = {
      toolCall,
      result: createErrorToolResult(`Tool call "${toolCall.name}" was not executed: the response hit the output token limit, so its arguments may be truncated. Re-issue the tool call with complete arguments.`),
      isError: true
    };
    await emitToolExecutionEnd(finalized, emit);
    const toolResultMessage = createToolResultMessage(finalized);
    await emitToolResultMessage(toolResultMessage, emit);
    messages.push(toolResultMessage);
  }
  return { messages, terminate: false };
}
async function executeToolCalls(currentContext, assistantMessage, config, signal, emit) {
  const toolCalls = assistantMessage.content.filter((c) => c.type === "toolCall");
  const hasSequentialToolCall = toolCalls.some((tc) => currentContext.tools?.find((t) => t.name === tc.name)?.executionMode === "sequential");
  if (config.toolExecution === "sequential" || hasSequentialToolCall) {
    return executeToolCallsSequential(currentContext, assistantMessage, toolCalls, config, signal, emit);
  }
  return executeToolCallsParallel(currentContext, assistantMessage, toolCalls, config, signal, emit);
}
async function executeToolCallsSequential(currentContext, assistantMessage, toolCalls, config, signal, emit) {
  const finalizedCalls = [];
  const messages = [];
  for (const toolCall of toolCalls) {
    await emit({
      type: "tool_execution_start",
      toolCallId: toolCall.id,
      toolName: toolCall.name,
      args: toolCall.arguments
    });
    const preparation = await prepareToolCall(currentContext, assistantMessage, toolCall, config, signal);
    let finalized;
    if (preparation.kind === "immediate") {
      finalized = {
        toolCall,
        result: preparation.result,
        isError: preparation.isError
      };
    } else {
      const executed = await executePreparedToolCall(preparation, signal, emitToolExecutionUpdate(toolCall, emit));
      finalized = await finalizeExecutedToolCall(currentContext, assistantMessage, preparation, executed, config, signal);
    }
    await emitToolExecutionEnd(finalized, emit);
    const toolResultMessage = createToolResultMessage(finalized);
    await emitToolResultMessage(toolResultMessage, emit);
    finalizedCalls.push(finalized);
    messages.push(toolResultMessage);
  }
  return {
    messages,
    terminate: shouldTerminateToolBatch(finalizedCalls)
  };
}
async function executeToolCallsParallel(currentContext, assistantMessage, toolCalls, config, signal, emit) {
  const finalizedCalls = [];
  for (const toolCall of toolCalls) {
    await emit({
      type: "tool_execution_start",
      toolCallId: toolCall.id,
      toolName: toolCall.name,
      args: toolCall.arguments
    });
    const preparation = await prepareToolCall(currentContext, assistantMessage, toolCall, config, signal);
    if (preparation.kind === "immediate") {
      const finalized = {
        toolCall,
        result: preparation.result,
        isError: preparation.isError
      };
      await emitToolExecutionEnd(finalized, emit);
      finalizedCalls.push(finalized);
      continue;
    }
    finalizedCalls.push(async () => {
      if (signal?.aborted) {
        const finalized2 = {
          toolCall,
          result: createErrorToolResult("Operation aborted"),
          isError: true
        };
        await emitToolExecutionEnd(finalized2, emit);
        return finalized2;
      }
      const executed = await executePreparedToolCall(preparation, signal, emitToolExecutionUpdate(toolCall, emit));
      const finalized = await finalizeExecutedToolCall(currentContext, assistantMessage, preparation, executed, config, signal);
      await emitToolExecutionEnd(finalized, emit);
      return finalized;
    });
  }
  const orderedFinalizedCalls = await Promise.all(finalizedCalls.map((entry) => typeof entry === "function" ? entry() : Promise.resolve(entry)));
  const messages = [];
  for (const finalized of orderedFinalizedCalls) {
    const toolResultMessage = createToolResultMessage(finalized);
    await emitToolResultMessage(toolResultMessage, emit);
    messages.push(toolResultMessage);
  }
  return {
    messages,
    terminate: shouldTerminateToolBatch(orderedFinalizedCalls)
  };
}
function shouldTerminateToolBatch(finalizedCalls) {
  return finalizedCalls.length > 0 && finalizedCalls.every((finalized) => finalized.result.terminate === true);
}
function prepareToolCallArguments(tool, toolCall) {
  if (!tool.prepareArguments) {
    return toolCall;
  }
  const preparedArguments = tool.prepareArguments(toolCall.arguments);
  if (preparedArguments === toolCall.arguments) {
    return toolCall;
  }
  return {
    ...toolCall,
    arguments: preparedArguments
  };
}
async function prepareToolCall(currentContext, assistantMessage, toolCall, config, signal, tools = currentContext.tools ?? []) {
  if (signal?.aborted) {
    return {
      kind: "immediate",
      result: createErrorToolResult("Operation aborted"),
      isError: true
    };
  }
  const tool = tools.find((t) => t.name === toolCall.name);
  if (!tool) {
    return {
      kind: "immediate",
      result: createErrorToolResult(`Tool ${toolCall.name} not found`),
      isError: true
    };
  }
  try {
    const preparedToolCall = prepareToolCallArguments(tool, toolCall);
    const validatedArgs = validateToolArguments(tool, preparedToolCall);
    if (config.beforeToolCall) {
      const beforeResult = await config.beforeToolCall({
        assistantMessage,
        toolCall,
        args: validatedArgs,
        context: currentContext
      }, signal);
      if (signal?.aborted) {
        return {
          kind: "immediate",
          result: createErrorToolResult("Operation aborted"),
          isError: true
        };
      }
      if (beforeResult?.block) {
        const result = createErrorToolResult(beforeResult.reason || "Tool execution was blocked");
        if (beforeResult.terminate === true) {
          result.terminate = true;
        }
        return {
          kind: "immediate",
          result,
          isError: true
        };
      }
    }
    return {
      kind: "prepared",
      toolCall,
      tool,
      args: validatedArgs
    };
  } catch (error) {
    return {
      kind: "immediate",
      result: createErrorToolResult(error instanceof Error ? error.message : String(error)),
      isError: true
    };
  }
}
function emitToolExecutionUpdate(toolCall, emit) {
  return (partialResult) => emit({
    type: "tool_execution_update",
    toolCallId: toolCall.id,
    toolName: toolCall.name,
    args: toolCall.arguments,
    partialResult
  });
}
async function executePreparedToolCall(prepared, signal, onUpdate) {
  const updateEvents = [];
  let acceptingUpdates = true;
  const startedAt = performance.now();
  const elapsed = () => Math.round(performance.now() - startedAt);
  try {
    const result = await prepared.tool.execute(prepared.toolCall.id, prepared.args, signal, (partialResult) => {
      if (!acceptingUpdates)
        return;
      updateEvents.push(Promise.resolve(onUpdate(partialResult)));
    });
    const durationMs = elapsed();
    acceptingUpdates = false;
    await Promise.all(updateEvents);
    return { result, isError: result.isError === true, durationMs };
  } catch (error) {
    const durationMs = elapsed();
    acceptingUpdates = false;
    await Promise.all(updateEvents);
    return {
      result: createErrorToolResult(error instanceof Error ? error.message : String(error)),
      isError: true,
      durationMs
    };
  } finally {
    acceptingUpdates = false;
  }
}
async function finalizeExecutedToolCall(currentContext, assistantMessage, prepared, executed, config, signal) {
  let result = executed.result;
  let isError = executed.isError;
  if (config.afterToolCall) {
    try {
      const afterResult = await config.afterToolCall({
        assistantMessage,
        toolCall: prepared.toolCall,
        args: prepared.args,
        result,
        isError,
        context: currentContext
      }, signal);
      if (afterResult) {
        const structuredContent = afterResult.structuredContent ?? (afterResult.content ? void 0 : result.structuredContent);
        result = {
          ...result,
          content: afterResult.content ?? result.content,
          details: afterResult.details ?? result.details,
          usage: afterResult.usage ?? result.usage,
          terminate: afterResult.terminate ?? result.terminate
        };
        if (structuredContent === void 0)
          delete result.structuredContent;
        else
          result.structuredContent = structuredContent;
        isError = afterResult.isError ?? isError;
      }
    } catch (error) {
      result = createErrorToolResult(error instanceof Error ? error.message : String(error));
      isError = true;
    }
  }
  return {
    toolCall: prepared.toolCall,
    result,
    isError,
    durationMs: executed.durationMs
  };
}
function createErrorToolResult(message) {
  return {
    content: [{ type: "text", text: message }],
    details: {}
  };
}
async function emitToolExecutionEnd(finalized, emit) {
  await emit({
    type: "tool_execution_end",
    toolCallId: finalized.toolCall.id,
    toolName: finalized.toolCall.name,
    result: finalized.result,
    isError: finalized.isError,
    ...finalized.durationMs === void 0 ? {} : { durationMs: finalized.durationMs }
  });
}
function createToolResultMessage(finalized) {
  return {
    role: "toolResult",
    toolCallId: finalized.toolCall.id,
    toolName: finalized.toolCall.name,
    // Untyped tools (JS extensions) can return results without content; normalize
    // so the null never enters session history or provider payloads.
    content: finalized.result.content ?? [],
    details: finalized.result.details,
    usage: finalized.result.usage,
    isError: finalized.isError,
    ...finalized.durationMs === void 0 ? {} : { durationMs: finalized.durationMs },
    timestamp: Date.now()
  };
}
async function emitToolResultMessage(toolResultMessage, emit) {
  await emit({ type: "message_start", message: toolResultMessage });
  await emit({ type: "message_end", message: toolResultMessage });
}

// workers/pi-runtime/src/pi-json-codec.ts
var PI_NUMBER_WRAPPER_KEY = "$pi.number.v1";
var maximumDepth = 64;
var maximumItems = 1e6;
function invalid(path, message) {
  throw new PiRuntimeError("INVALID_CONTEXT", `${path} ${message}`);
}
function walkPiJson(value, path, depth, traversal) {
  if (depth > maximumDepth) invalid(path, `exceeds maximum depth ${maximumDepth}`);
  if (traversal.items >= maximumItems) invalid(path, `exceeds encoded item limit ${maximumItems}`);
  traversal.items += 1;
  if (value === null || typeof value === "boolean") return value;
  if (typeof value === "string") {
    assertUnicodeScalarString(value, path);
    return normalizeCanonicalText(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) invalid(path, "must be a finite JSON number");
    if (Object.is(value, -0)) invalid(path, "negative zero is unsupported");
    if (Number.isSafeInteger(value)) return value;
    if (traversal.mode === "decode") invalid(path, "durable numbers must be safe integers or wrappers");
    if (traversal.mode === "validate") return value;
    if (depth + 1 > maximumDepth) invalid(path, `exceeds maximum depth ${maximumDepth}`);
    if (traversal.items + 2 > maximumItems) invalid(path, `exceeds encoded item limit ${maximumItems}`);
    traversal.items += 2;
    return { [PI_NUMBER_WRAPPER_KEY]: value.toString() };
  }
  if (value instanceof Uint8Array) invalid(path, "must be JSON, not bytes");
  if (typeof value !== "object") invalid(path, `has an unsupported ${typeof value} value`);
  if (traversal.seen.has(value)) invalid(path, "cyclic or repeated object references are unsupported");
  traversal.seen.add(value);
  if (Array.isArray(value)) {
    if (Object.getPrototypeOf(value) !== Array.prototype) invalid(path, "must be a plain array");
    if (value.length > maximumItems - traversal.items) invalid(path, `exceeds encoded item limit ${maximumItems}`);
    const keys2 = Reflect.ownKeys(value);
    if (keys2.length !== value.length + 1) invalid(path, "sparse or custom arrays are unsupported");
    for (const key of keys2) {
      if (key === "length") continue;
      if (typeof key !== "string" || !/^(0|[1-9][0-9]*)$/.test(key) || Number(key) >= value.length) {
        invalid(path, "arrays cannot have custom properties");
      }
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      if (descriptor === void 0 || !descriptor.enumerable || !("value" in descriptor)) {
        invalid(`${path}[${key}]`, "must be an enumerable data property");
      }
    }
    const result2 = [];
    for (let index = 0; index < value.length; index += 1) {
      const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
      if (descriptor === void 0 || !("value" in descriptor)) invalid(path, "sparse arrays are unsupported");
      result2.push(walkPiJson(descriptor.value, `${path}[${index}]`, depth + 1, traversal));
    }
    return result2;
  }
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) invalid(path, "must be a plain object");
  const keys = Reflect.ownKeys(value);
  if (keys.length > maximumItems - traversal.items) invalid(path, `exceeds encoded item limit ${maximumItems}`);
  const entries2 = [];
  const normalizedKeys = /* @__PURE__ */ new Set();
  for (const key of keys) {
    if (typeof key !== "string") invalid(path, "symbol keys are unsupported");
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (descriptor === void 0 || !descriptor.enumerable || !("value" in descriptor)) {
      invalid(`${path}.${key}`, "must be an enumerable data property");
    }
    assertUnicodeScalarString(key, path);
    const normalizedKey = normalizeCanonicalText(key);
    if (normalizedKeys.has(normalizedKey)) invalid(path, `has duplicate normalized key ${JSON.stringify(normalizedKey)}`);
    normalizedKeys.add(normalizedKey);
    entries2.push([normalizedKey, descriptor.value]);
  }
  traversal.items += keys.length;
  if (normalizedKeys.has(PI_NUMBER_WRAPPER_KEY)) {
    if (traversal.mode !== "decode") invalid(path, `uses the reserved key ${PI_NUMBER_WRAPPER_KEY}`);
    if (entries2.length !== 1) invalid(path, "misuses the reserved number-wrapper key");
    const decimal2 = walkPiJson(entries2[0][1], `${path}.${PI_NUMBER_WRAPPER_KEY}`, depth + 1, traversal);
    if (typeof decimal2 !== "string" || decimal2.length > 32) invalid(path, "number wrapper must hold a bounded decimal string");
    const restored = Number(decimal2);
    if (!Number.isFinite(restored) || Object.is(restored, -0) || Number.isSafeInteger(restored) || restored.toString() !== decimal2) invalid(path, "number wrapper is not a canonical non-safe-integer decimal");
    return restored;
  }
  const result = {};
  for (const [key, entry] of entries2) {
    Object.defineProperty(result, key, {
      configurable: true,
      enumerable: true,
      writable: true,
      value: walkPiJson(entry, `${path}.${key}`, depth + 1, traversal)
    });
  }
  return result;
}
function validatePiJson(value) {
  return walkPiJson(value, "$", 0, { mode: "validate", seen: /* @__PURE__ */ new WeakSet(), items: 0 });
}
function encodePiJson(value) {
  return normalizeProtocolValue(
    walkPiJson(value, "$", 0, { mode: "encode", seen: /* @__PURE__ */ new WeakSet(), items: 0 }),
    { maxDepth: maximumDepth, maxItems: maximumItems }
  );
}
function decodePiJson(value) {
  return walkPiJson(value, "$", 0, { mode: "decode", seen: /* @__PURE__ */ new WeakSet(), items: 0 });
}

// workers/pi-runtime/src/pi-tool-details-codec.ts
var PI_AGENT_CORE_TOOL_DETAILS_ENCODING = "pi-tool-details-json-v1";
var maximumValueBytes = 4 << 20;
function ownDataField(value, field) {
  if (value === null || typeof value !== "object") return void 0;
  const descriptor = Object.getOwnPropertyDescriptor(value, field);
  return descriptor !== void 0 && "value" in descriptor ? descriptor.value : void 0;
}
function hasRawDetailsNumber(details) {
  let source;
  try {
    source = validatePiJson(details);
  } catch {
    return false;
  }
  const pending = [source];
  while (pending.length > 0) {
    const value = pending.pop();
    if (typeof value === "number" && !Number.isSafeInteger(value)) return true;
    if (value !== null && typeof value === "object") {
      for (const entry of Object.values(value)) pending.push(entry);
    }
  }
  return false;
}
function detailsFields(message, encode) {
  if (message.detailsEncoding !== void 0) {
    if (message.detailsEncoding !== PI_AGENT_CORE_TOOL_DETAILS_ENCODING || message.details === void 0) {
      throw new PiRuntimeError("INVALID_CONTEXT", "Pi tool details encoding is unsupported or missing details");
    }
    return { ...message, details: encode ? encodePiJson(message.details) : decodePiJson(message.details) };
  }
  if (encode && message.details !== void 0 && hasRawDetailsNumber(message.details)) {
    return { ...message, detailsEncoding: PI_AGENT_CORE_TOOL_DETAILS_ENCODING, details: encodePiJson(message.details) };
  }
  return message;
}
function encodePiAgentCoreToolResult(value) {
  const result = exactRecord2(
    value,
    ["version", "toolCallId", "toolName", "content", "isError", "timestamp"],
    ["details"],
    "piTool.result",
    "INVALID_CONTEXT"
  );
  if (result.version !== 1) throw new PiRuntimeError("INVALID_CONTEXT", "Pi tool result version is unsupported");
  return boundedProtocolValue({
    ...result,
    ...result.details === void 0 ? {} : {
      detailsEncoding: PI_AGENT_CORE_TOOL_DETAILS_ENCODING,
      details: encodePiJson(result.details)
    }
  }, maximumValueBytes, "piTool.encodedResult", "INVALID_CONTEXT");
}
function decodePiAgentCoreToolResultMessage(value) {
  const message = exactRecord2(
    value,
    ["role", "toolCallId", "toolName", "content", "isError", "timestamp"],
    ["details", "detailsEncoding"],
    "piTool.message",
    "INVALID_CONTEXT"
  );
  return detailsFields(message, false);
}
function encodePiAgentCoreToolResultMessage(value) {
  const message = exactRecord2(
    value,
    ["role", "toolCallId", "toolName", "content", "isError", "timestamp"],
    ["details", "detailsEncoding"],
    "piTool.message",
    "INVALID_CONTEXT"
  );
  return detailsFields(message, true);
}
function normalizePiAgentCoreToolSettlement(value, request) {
  const payload = request?.payload;
  const call = ownDataField(payload, "toolCall");
  const outcome = ownDataField(value, "outcome");
  const result = ownDataField(outcome, "result");
  if (request?.service !== "external-tool" || request.operation !== "call" || ownDataField(payload, "protocol") !== "pi-agent-core" || ownDataField(payload, "version") !== 1 || ownDataField(value, "requestDigest") !== request.requestDigest || ownDataField(outcome, "kind") !== "success" || ownDataField(result, "version") !== 1 || ownDataField(result, "detailsEncoding") !== void 0 || ownDataField(call, "type") !== "toolCall" || typeof ownDataField(call, "id") !== "string" || typeof ownDataField(call, "name") !== "string" || ownDataField(result, "toolCallId") !== ownDataField(call, "id") || ownDataField(result, "toolName") !== ownDataField(call, "name") || !hasRawDetailsNumber(ownDataField(result, "details"))) return value;
  const settlement = exactRecord2(value, ["requestDigest", "outcome"], [], "piTool.engineSettlement", "INVALID_CONTEXT");
  const success = exactRecord2(settlement.outcome, ["kind", "result"], [], "piTool.outcome", "INVALID_CONTEXT");
  return { ...settlement, outcome: { ...success, result: encodePiAgentCoreToolResult(success.result) } };
}

// workers/pi-runtime/src/pi-cost-codec.ts
var PI_AGENT_CORE_MODEL_PROTOCOL_VERSION = 2;
var PI_AGENT_CORE_COST_ENCODING = "pi-cost-decimal-v1";
var maximumValueBytes2 = 4 << 20;
var costFields = ["input", "output", "cacheRead", "cacheWrite", "total"];
var PiToolArgumentsEncodingError = class extends PiRuntimeError {
  constructor(cause) {
    super("INVALID_CONTEXT", "Pi tool call arguments are not valid encoded JSON", { cause });
    this.name = "PiToolArgumentsEncodingError";
  }
};
function assistantContent(content, encode) {
  let source;
  try {
    source = encode ? validatePiJson(content) : content;
  } catch (error) {
    throw new PiToolArgumentsEncodingError(error);
  }
  if (!Array.isArray(source)) return source;
  return source.map((block) => {
    if (block === null || typeof block !== "object" || Array.isArray(block) || block instanceof Uint8Array || !("type" in block) || block.type !== "toolCall" || !("arguments" in block)) return block;
    try {
      return {
        ...block,
        arguments: encode ? encodePiJson(block.arguments) : decodePiJson(block.arguments)
      };
    } catch (error) {
      throw new PiToolArgumentsEncodingError(error);
    }
  });
}
function contextTools(tools, encode) {
  const source = encode ? validatePiJson(tools) : tools;
  if (!Array.isArray(source)) return source;
  return source.map((tool) => {
    if (tool === null || typeof tool !== "object" || Array.isArray(tool) || tool instanceof Uint8Array || !("parameters" in tool)) return tool;
    return {
      ...tool,
      parameters: encode ? encodePiJson(tool.parameters) : decodePiJson(tool.parameters)
    };
  });
}
function assistantRecords(value) {
  const message = exactRecord2(
    value,
    ["role", "content", "api", "provider", "model", "usage", "stopReason", "timestamp"],
    ["responseModel", "responseId", "errorMessage", "rawStopReason", "endTurn"],
    "piModel.message",
    "INVALID_CONTEXT"
  );
  const usage = exactRecord2(
    message.usage,
    ["input", "output", "cacheRead", "cacheWrite", "totalTokens", "cost"],
    ["cacheWrite1h", "reasoning"],
    "piModel.message.usage",
    "INVALID_CONTEXT"
  );
  const cost = exactRecord2(
    usage.cost,
    costFields,
    ["encoding"],
    "piModel.message.usage.cost",
    "INVALID_CONTEXT"
  );
  if (message.role !== "assistant") {
    throw new PiRuntimeError("INVALID_CONTEXT", "Pi model response must be an assistant message");
  }
  return { message, usage, cost };
}
function checkedCost(value) {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0 || Object.is(value, -0)) {
    throw new PiRuntimeError("INVALID_CONTEXT", "Pi cost must be a finite nonnegative number without negative zero");
  }
  return value;
}
function decodedCost(value) {
  if (typeof value !== "string" || value.length > 32) {
    throw new PiRuntimeError("INVALID_CONTEXT", "encoded Pi cost must be a bounded decimal string");
  }
  const number2 = checkedCost(Number(value));
  if (number2.toString() !== value) {
    throw new PiRuntimeError("INVALID_CONTEXT", "encoded Pi cost is not a canonical Number decimal");
  }
  return number2;
}
function isPlainRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value) && !(value instanceof Uint8Array);
}
function withoutPiAiResponseMetadata(value) {
  if (!isPlainRecord(value)) return value;
  const { durationMs, thinkingLevel, providerThinkingLevel, ...message } = value;
  if (durationMs !== void 0 && (typeof durationMs !== "number" || !Number.isSafeInteger(durationMs) || durationMs < 0) || thinkingLevel !== void 0 && typeof thinkingLevel !== "string" || providerThinkingLevel !== void 0 && typeof providerThinkingLevel !== "string") {
    return value;
  }
  const usage = message.usage;
  if (!isPlainRecord(usage) || !isPlainRecord(usage.cost)) return message;
  const { totalFromProvider, ...cost } = usage.cost;
  if (totalFromProvider !== void 0 && typeof totalFromProvider !== "boolean") return message;
  return { ...message, usage: { ...usage, cost } };
}
function encodePiAgentCoreAssistantMessage(value) {
  const { message, usage, cost } = assistantRecords(withoutPiAiResponseMetadata(value));
  if (cost.encoding !== void 0) {
    throw new PiRuntimeError("INVALID_CONTEXT", "provider Pi costs must be numeric, not already encoded");
  }
  const encodedCost = Object.fromEntries(costFields.map((field) => [field, checkedCost(cost[field]).toString()]));
  return boundedProtocolValue({
    ...message,
    content: assistantContent(message.content, true),
    usage: { ...usage, cost: { encoding: PI_AGENT_CORE_COST_ENCODING, ...encodedCost } }
  }, maximumValueBytes2, "piModel.encodedMessage", "INVALID_CONTEXT");
}
function decodePiAgentCoreAssistantMessage(value) {
  const normalized = boundedProtocolValue(value, maximumValueBytes2, "piModel.message", "INVALID_CONTEXT");
  const { message, usage, cost } = assistantRecords(normalized);
  let decode;
  if (cost.encoding === void 0) {
    decode = checkedCost;
  } else {
    if (cost.encoding !== PI_AGENT_CORE_COST_ENCODING) {
      throw new PiRuntimeError("INVALID_CONTEXT", "Pi cost encoding is unsupported");
    }
    decode = decodedCost;
  }
  const numericCost = {
    input: decode(cost.input),
    output: decode(cost.output),
    cacheRead: decode(cost.cacheRead),
    cacheWrite: decode(cost.cacheWrite),
    total: decode(cost.total)
  };
  return {
    ...message,
    role: "assistant",
    content: assistantContent(message.content, false),
    api: message.api,
    provider: message.provider,
    model: message.model,
    stopReason: message.stopReason,
    timestamp: message.timestamp,
    usage: {
      ...usage,
      input: usage.input,
      output: usage.output,
      cacheRead: usage.cacheRead,
      cacheWrite: usage.cacheWrite,
      totalTokens: usage.totalTokens,
      cost: numericCost
    }
  };
}
function encodePiAgentCoreModelSettlement(message) {
  return { version: PI_AGENT_CORE_MODEL_PROTOCOL_VERSION, message: encodePiAgentCoreAssistantMessage(message) };
}
function decodePiAgentCoreModelSettlement(value) {
  const result = exactRecord2(value, ["version", "message"], [], "piModel.settlement", "INVALID_CONTEXT");
  const { cost } = assistantRecords(result.message);
  if (result.version === 1 && cost.encoding !== void 0 || result.version === PI_AGENT_CORE_MODEL_PROTOCOL_VERSION && cost.encoding !== PI_AGENT_CORE_COST_ENCODING || result.version !== 1 && result.version !== PI_AGENT_CORE_MODEL_PROTOCOL_VERSION) {
    throw new PiRuntimeError("INVALID_CONTEXT", "Pi settlement version and cost encoding disagree");
  }
  return decodePiAgentCoreAssistantMessage(result.message);
}
function encodePiAgentCoreModelContext(value) {
  return boundedProtocolValue({
    ...value,
    messages: value.messages.map((message) => message.role === "assistant" ? encodePiAgentCoreAssistantMessage(message) : message.role === "toolResult" ? encodePiAgentCoreToolResultMessage(message) : message),
    ...value.tools === void 0 ? {} : { tools: contextTools(value.tools, true) }
  }, maximumValueBytes2, "piModel.context", "INVALID_CONTEXT");
}
function decodePiAgentCoreModelContext(value) {
  const normalized = boundedProtocolValue(value, maximumValueBytes2, "piModel.context", "INVALID_CONTEXT");
  const context = exactRecord2(normalized, ["messages"], ["systemPrompt", "tools"], "piModel.context", "INVALID_CONTEXT");
  if (!Array.isArray(context.messages)) {
    throw new PiRuntimeError("INVALID_CONTEXT", "Pi model context messages must be an array");
  }
  return {
    ...context,
    messages: context.messages.map((message) => message !== null && typeof message === "object" && message.role === "assistant" ? decodePiAgentCoreAssistantMessage(message) : message !== null && typeof message === "object" && message.role === "toolResult" ? decodePiAgentCoreToolResultMessage(message) : message),
    ...context.tools === void 0 ? {} : { tools: contextTools(context.tools, false) }
  };
}
function ownDataField2(value, field) {
  if (value === null || typeof value !== "object") return void 0;
  const descriptor = Object.getOwnPropertyDescriptor(value, field);
  return descriptor !== void 0 && "value" in descriptor ? descriptor.value : void 0;
}
function hasRawToolArgumentNumber(message) {
  let content;
  try {
    content = validatePiJson(ownDataField2(message, "content"));
  } catch {
    return false;
  }
  if (!Array.isArray(content)) return false;
  for (const block of content) {
    if (ownDataField2(block, "type") !== "toolCall") continue;
    const pending = [ownDataField2(block, "arguments")];
    while (pending.length > 0) {
      const value = pending.pop();
      if (typeof value === "number" && !Number.isSafeInteger(value)) return true;
      if (value !== null && typeof value === "object") {
        for (const entry of Object.values(value)) pending.push(entry);
      }
    }
  }
  return false;
}
function normalizePiAgentCoreSettlement(value, request) {
  const toolSettlement = normalizePiAgentCoreToolSettlement(value, request);
  if (toolSettlement !== value) return toolSettlement;
  const payload = request?.payload;
  if (request?.service !== "model" || request.operation !== "complete" || payload === null || typeof payload !== "object" || Array.isArray(payload) || payload instanceof Uint8Array || payload.protocol !== "pi-agent-core" || payload.version !== 1 && payload.version !== PI_AGENT_CORE_MODEL_PROTOCOL_VERSION) return value;
  const message = ownDataField2(ownDataField2(ownDataField2(value, "outcome"), "result"), "message");
  const cost = ownDataField2(ownDataField2(message, "usage"), "cost");
  const rawCost = costFields.some((field) => {
    const number2 = ownDataField2(cost, field);
    return typeof number2 === "number" && !Number.isSafeInteger(number2);
  });
  if (!rawCost && !hasRawToolArgumentNumber(message)) return value;
  const settlement = exactRecord2(value, ["requestDigest", "outcome"], [], "piModel.engineSettlement", "INVALID_CONTEXT");
  const outcome = exactRecord2(settlement.outcome, ["kind"], ["result", "code", "message", "retryable", "reason"], "piModel.outcome", "INVALID_CONTEXT");
  if (outcome.kind !== "success") return value;
  const result = exactRecord2(outcome.result, ["version", "message"], [], "piModel.settlement", "INVALID_CONTEXT");
  if (result.version !== 1) return value;
  return {
    ...settlement,
    outcome: { ...outcome, result: encodePiAgentCoreModelSettlement(result.message) }
  };
}

// workers/pi-runtime/src/pi-agent-core-adapter.ts
var PI_AGENT_CORE_PACKAGE_VERSION = "1.8.0";
var PI_AGENT_CORE_ADAPTER_ABI_VERSION = 2;
var PI_AGENT_CORE_STATE_VERSION = 2;
var modelOperation = "complete";
var maximumAdapterValueBytes = 4 << 20;
var maximumErrorMessageBytes = 256;
function boundedPiErrorMessage(value, fallback) {
  return boundedErrorText(value, fallback, maximumErrorMessageBytes);
}
function isRecord(value) {
  return value !== void 0 && value !== null && typeof value === "object" && !Array.isArray(value) && !(value instanceof Uint8Array);
}
var modelPayloadCodec = {
  compact(state, payload) {
    if (!isRecord(state) || state.phase !== "waiting_model" || !Array.isArray(state.messages) || !isRecord(payload) || !isRecord(payload.context) || !Array.isArray(payload.context.messages)) {
      return void 0;
    }
    const stored = encodeCanonicalCbor(state.messages);
    const sent = encodeCanonicalCbor(payload.context.messages);
    if (stored.length !== sent.length || !stored.every((byte, index) => byte === sent[index])) {
      return void 0;
    }
    return { ...payload, context: { ...payload.context, messages: null } };
  },
  expand(state, payload) {
    if (!isRecord(state) || state.phase !== "waiting_model" || !Array.isArray(state.messages) || !isRecord(payload) || !isRecord(payload.context) || payload.context.messages !== null) {
      throw new PiRuntimeError("INVALID_CHECKPOINT", "invalid shared Pi model transcript");
    }
    return { ...payload, context: { ...payload.context, messages: state.messages } };
  }
};
function createPiAgentCoreInitialState() {
  return {
    version: PI_AGENT_CORE_STATE_VERSION,
    phase: "ready",
    messages: [],
    pendingToolCalls: []
  };
}
function wrapToolSchemaNumbers(configuration) {
  const record = configuration;
  const tools = record.tools;
  if (!Array.isArray(tools)) {
    return configuration;
  }
  return {
    ...configuration,
    tools: tools.map((tool) => {
      if (tool === null || typeof tool !== "object" || Array.isArray(tool)) {
        return tool;
      }
      const toolRecord = tool;
      if (!("parameters" in toolRecord)) {
        return tool;
      }
      try {
        return { ...toolRecord, parameters: encodePiJson(toolRecord.parameters) };
      } catch (error) {
        throw new PiRuntimeError(
          "INVALID_CONFIGURATION",
          "Pi tool schema must be raw JSON without reserved wrapper keys",
          { cause: error }
        );
      }
    })
  };
}
function lastTranscriptTimestamp(messages) {
  const last = messages.at(-1);
  if (last !== null && typeof last === "object" && !Array.isArray(last) && !(last instanceof Uint8Array) && typeof last.timestamp === "number" && Number.isSafeInteger(last.timestamp) && last.timestamp >= 0) {
    return last.timestamp;
  }
  return 0;
}
function unsuccessfulToolResultMessage(call, settlement, timestamp) {
  if (typeof call.id !== "string" || typeof call.name !== "string") {
    throw new Error("Pi pending tool call identity is invalid");
  }
  let text;
  let details;
  if (settlement === null) {
    text = "The tool call was not executed because an earlier tool call in the same batch did not succeed.";
    details = { kind: "not_executed" };
  } else if (settlement.kind === "error") {
    text = `The tool call failed (${settlement.code}): ${settlement.message}`;
    details = { kind: "error", code: settlement.code, retryable: settlement.retryable };
  } else if (settlement.kind === "interrupted_unknown") {
    text = `The outcome of the tool call is unknown (${settlement.reason}). It may or may not have taken effect.`;
    details = { kind: "interrupted_unknown", reason: settlement.reason };
  } else {
    text = `The tool call was abandoned and did not complete (${settlement.reason}).`;
    details = { kind: "abandoned", reason: settlement.reason };
  }
  return normalizeProtocolValue({
    role: "toolResult",
    toolCallId: call.id,
    toolName: call.name,
    content: [{ type: "text", text }],
    details: { toolSettlement: details },
    isError: true,
    timestamp
  });
}
function createPiAgentCoreFactory(configuration) {
  const normalizedConfiguration = boundedProtocolValue(
    wrapToolSchemaNumbers(configuration),
    maximumAdapterValueBytes,
    "piAgentCore.configuration",
    "INVALID_CONFIGURATION"
  );
  const configurationRecord = exactRecord2(
    normalizedConfiguration,
    ["systemPrompt", "model", "tools"],
    [],
    "piAgentCore.configuration",
    "INVALID_CONFIGURATION"
  );
  if (typeof configurationRecord.systemPrompt !== "string") {
    throw new PiRuntimeError(
      "INVALID_CONFIGURATION",
      "piAgentCore.configuration.systemPrompt must be a string"
    );
  }
  const modelRecord = exactRecord2(
    configurationRecord.model,
    ["id", "api", "provider", "reasoning", "input", "contextWindow", "maxTokens"],
    [],
    "piAgentCore.configuration.model",
    "INVALID_CONFIGURATION"
  );
  for (const field of ["id", "api", "provider"]) {
    if (typeof modelRecord[field] !== "string" || modelRecord[field].length === 0 || modelRecord[field].length > 256) {
      throw new PiRuntimeError(
        "INVALID_CONFIGURATION",
        `piAgentCore.configuration.model.${field} must be a bounded non-empty string`
      );
    }
  }
  if (typeof modelRecord.reasoning !== "boolean") {
    throw new PiRuntimeError(
      "INVALID_CONFIGURATION",
      "piAgentCore.configuration.model.reasoning must be a boolean"
    );
  }
  if (!Array.isArray(modelRecord.input) || modelRecord.input.length === 0 || modelRecord.input.length > 2 || modelRecord.input.some((value) => value !== "text" && value !== "image") || new Set(modelRecord.input).size !== modelRecord.input.length) {
    throw new PiRuntimeError(
      "INVALID_CONFIGURATION",
      "piAgentCore.configuration.model.input must contain unique supported input modes"
    );
  }
  const contextWindow = boundedSafeInteger(
    modelRecord.contextWindow,
    1,
    "piAgentCore.configuration.model.contextWindow",
    "INVALID_CONFIGURATION"
  );
  const maxTokens = boundedSafeInteger(
    modelRecord.maxTokens,
    1,
    "piAgentCore.configuration.model.maxTokens",
    "INVALID_CONFIGURATION"
  );
  if (maxTokens > contextWindow) {
    throw new PiRuntimeError(
      "INVALID_CONFIGURATION",
      "piAgentCore.configuration.model.maxTokens exceeds its context window"
    );
  }
  if (!Array.isArray(configurationRecord.tools)) {
    throw new PiRuntimeError(
      "INVALID_CONFIGURATION",
      "piAgentCore.configuration.tools must be an array"
    );
  }
  const toolNames = /* @__PURE__ */ new Set();
  const toolDefinitions = configurationRecord.tools.map((tool, index) => {
    const toolRecord = exactRecord2(
      tool,
      ["name", "description", "parameters", "replayPolicy"],
      [],
      `piAgentCore.configuration.tools[${index}]`,
      "INVALID_CONFIGURATION"
    );
    if (typeof toolRecord.name !== "string" || toolRecord.name.length === 0 || typeof toolRecord.description !== "string" || toolRecord.description.length === 0 || toolRecord.parameters === null || typeof toolRecord.parameters !== "object" || Array.isArray(toolRecord.parameters) || toolRecord.parameters instanceof Uint8Array || Object.getPrototypeOf(toolRecord.parameters) !== Object.prototype && Object.getPrototypeOf(toolRecord.parameters) !== null || toolRecord.replayPolicy !== "safe" && toolRecord.replayPolicy !== "idempotency-key" && toolRecord.replayPolicy !== "never" && toolRecord.replayPolicy !== "confirm") {
      throw new PiRuntimeError(
        "INVALID_CONFIGURATION",
        `piAgentCore.configuration.tools[${index}] is invalid`
      );
    }
    if (toolNames.has(toolRecord.name)) {
      throw new PiRuntimeError(
        "INVALID_CONFIGURATION",
        `piAgentCore.configuration.tools contains duplicate name ${toolRecord.name}`
      );
    }
    const replayPolicy = toolRecord.replayPolicy;
    let parameters;
    try {
      parameters = decodePiJson(toolRecord.parameters);
    } catch {
      throw new PiRuntimeError(
        "INVALID_CONFIGURATION",
        `piAgentCore.configuration.tools[${index}].parameters is not JSON`
      );
    }
    toolNames.add(toolRecord.name);
    return Object.freeze({
      name: toolRecord.name,
      description: toolRecord.description,
      parameters: structuredClone(parameters),
      replayPolicy
    });
  });
  const toolRegistry = new Map(toolDefinitions.map((tool) => [tool.name, tool]));
  const runtimeTools = toolDefinitions.map((tool) => Object.freeze({
    name: tool.name,
    label: tool.name,
    description: tool.description,
    parameters: structuredClone(tool.parameters),
    executionMode: "sequential",
    async execute() {
      throw new Error("Pi tools execute only through the durable external effect boundary");
    }
  }));
  const advertisedTools = toolDefinitions.map((tool) => Object.freeze({
    name: tool.name,
    description: tool.description,
    parameters: structuredClone(tool.parameters)
  }));
  const systemPrompt = configurationRecord.systemPrompt;
  const modelConfiguration = Object.freeze({
    id: modelRecord.id,
    api: modelRecord.api,
    provider: modelRecord.provider,
    reasoning: modelRecord.reasoning,
    input: [...modelRecord.input],
    contextWindow,
    maxTokens
  });
  const piModel = Object.freeze({
    id: modelConfiguration.id,
    name: modelConfiguration.id,
    api: modelConfiguration.api,
    provider: modelConfiguration.provider,
    baseUrl: "",
    reasoning: modelConfiguration.reasoning,
    input: [...modelConfiguration.input],
    cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
    contextWindow: modelConfiguration.contextWindow,
    maxTokens: modelConfiguration.maxTokens
  });
  const loopConfiguration = {
    model: piModel,
    convertToLlm(messages) {
      return messages;
    },
    finishTurn() {
      return { action: "end" };
    },
    toolExecution: "sequential"
  };
  const transcriptPrefix = (tools) => {
    const message = createInitialSystemMessage(systemPrompt, tools.map((tool) => toToolDeclaration(tool)));
    return message === void 0 ? [] : [message];
  };
  const withoutTranscriptPrefix = (messages, prefixLength) => {
    for (let index = 0; index < prefixLength; index += 1) {
      if (messages[index]?.role !== "system") {
        throw new Error("Pi transcript lost the configured system message");
      }
    }
    const rest = messages.slice(prefixLength);
    if (rest.some((message) => message.role === "system")) {
      throw new Error("Pi declared a system message outside the configured prompt and tools");
    }
    return rest;
  };
  const runtimePrefix = transcriptPrefix(runtimeTools);
  const capturedModelContext = (piContext, prefixLength) => ({
    systemPrompt,
    messages: structuredClone(withoutTranscriptPrefix(piContext.messages, prefixLength)),
    tools: structuredClone(advertisedTools)
  });
  const factory = (factoryContext) => {
    if (factoryContext.adapterAbiVersion !== PI_AGENT_CORE_ADAPTER_ABI_VERSION || factoryContext.checkpointSchemaVersion !== PI_AGENT_CORE_STATE_VERSION) {
      throw new PiRuntimeError(
        "INVALID_CONFIGURATION",
        `Pi Agent Core adapter ABI v${PI_AGENT_CORE_ADAPTER_ABI_VERSION} and state v${PI_AGENT_CORE_STATE_VERSION} require exact matching runtime identity versions`
      );
    }
    return {
      modelOperation,
      async advance(context) {
        const stateRecord = exactRecord2(
          context.state,
          ["version", "phase", "messages", "pendingToolCalls"],
          [],
          "piAgentCore.state",
          "CORE_OUTPUT_INVALID"
        );
        if (stateRecord.version !== PI_AGENT_CORE_STATE_VERSION) {
          throw new Error("Pi Agent Core state version is unsupported");
        }
        if (stateRecord.phase !== "ready" && stateRecord.phase !== "waiting_model" && stateRecord.phase !== "waiting_tools" && stateRecord.phase !== "complete" && stateRecord.phase !== "failed") {
          throw new Error("Pi Agent Core state phase is unsupported");
        }
        if (!Array.isArray(stateRecord.messages) || !Array.isArray(stateRecord.pendingToolCalls)) {
          throw new Error("Pi Agent Core state message and tool queues must be arrays");
        }
        const state = {
          version: PI_AGENT_CORE_STATE_VERSION,
          phase: stateRecord.phase,
          messages: stateRecord.messages.map((message) => normalizeProtocolValue(message)),
          pendingToolCalls: stateRecord.pendingToolCalls.map((call) => normalizeProtocolValue(call))
        };
        if (context.input.kind === "turn_start") {
          if (state.phase !== "ready" || state.messages.length !== 0) {
            return {
              kind: "turn_error",
              state: { ...state, phase: "failed" },
              error: {
                code: "PI_STATE_MISMATCH",
                message: "Pi turn start requires a fresh adapter state",
                retryable: false
              }
            };
          }
          let timestamp;
          let prompts;
          if (context.input.input !== null && typeof context.input.input === "object" && !Array.isArray(context.input.input) && Object.hasOwn(context.input.input, "messages")) {
            const inputRecord = exactRecord2(context.input.input, ["messages"], [], "piAgentCore.turnInput", "CORE_OUTPUT_INVALID");
            if (!Array.isArray(inputRecord.messages) || inputRecord.messages.length < 1 || inputRecord.messages.length > 1024) {
              throw new Error("Pi public turn input requires bounded user messages");
            }
            timestamp = 0;
            prompts = inputRecord.messages.map((value) => {
              const message = exactRecord2(value, ["role", "content"], [], "piAgentCore.turnInput.message", "CORE_OUTPUT_INVALID");
              if (message.role !== "user" || typeof message.content !== "string" || message.content.length === 0) {
                throw new Error("Pi public turn input accepts only nonempty user messages");
              }
              return { role: "user", content: message.content, timestamp };
            });
          } else {
            const inputRecord = exactRecord2(context.input.input, ["prompt", "timestamp"], [], "piAgentCore.turnInput", "CORE_OUTPUT_INVALID");
            if (typeof inputRecord.prompt !== "string") throw new Error("Pi turn prompt must be a string");
            timestamp = boundedSafeInteger(inputRecord.timestamp, 0, "piAgentCore.turnInput.timestamp", "CORE_OUTPUT_INVALID");
            prompts = [{ role: "user", content: inputRecord.prompt, timestamp }];
          }
          let capturedContext;
          let modelCalls = 0;
          let modelMismatch = false;
          const captureModelBoundary = (model, piContext) => {
            modelCalls += 1;
            if (model.id !== piModel.id || model.api !== piModel.api || model.provider !== piModel.provider) {
              modelMismatch = true;
            }
            capturedContext = capturedModelContext(piContext, runtimePrefix.length);
            const stream = createAssistantMessageEventStream();
            const aborted = {
              role: "assistant",
              content: [],
              api: piModel.api,
              provider: piModel.provider,
              model: piModel.id,
              usage: {
                input: 0,
                output: 0,
                cacheRead: 0,
                cacheWrite: 0,
                totalTokens: 0,
                cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 }
              },
              stopReason: "aborted",
              errorMessage: "model request captured by the bounded adapter",
              timestamp
            };
            stream.push({ type: "error", reason: "aborted", error: aborted });
            return stream;
          };
          await runAgentLoop(
            prompts,
            { messages: [...runtimePrefix], tools: runtimeTools },
            loopConfiguration,
            async () => void 0,
            context.signal,
            captureModelBoundary
          );
          if (capturedContext === void 0 || modelCalls !== 1) {
            throw new Error("Pi did not produce exactly one bounded model request");
          }
          if (modelMismatch) {
            return {
              kind: "turn_error",
              state: { ...state, phase: "failed" },
              error: {
                code: "PI_MODEL_REQUEST_MISMATCH",
                message: "Pi invoked a model outside the immutable runtime configuration",
                retryable: false
              }
            };
          }
          const normalizedContext = encodePiAgentCoreModelContext(capturedContext);
          return {
            kind: "model_request",
            state: {
              version: PI_AGENT_CORE_STATE_VERSION,
              phase: "waiting_model",
              messages: structuredClone(normalizedContext.messages),
              pendingToolCalls: []
            },
            request: {
              service: "model",
              operation: modelOperation,
              replayPolicy: "never",
              payload: {
                protocol: "pi-agent-core",
                version: PI_AGENT_CORE_MODEL_PROTOCOL_VERSION,
                packageVersion: PI_AGENT_CORE_PACKAGE_VERSION,
                model: modelConfiguration,
                context: normalizedContext
              }
            }
          };
        }
        if (context.input.kind === "effect_settlement") {
          if (state.phase !== "waiting_model" || context.input.request.service !== "model" || context.input.request.operation !== modelOperation) {
            return {
              kind: "turn_error",
              state: { ...state, phase: "failed" },
              error: {
                code: "PI_STATE_MISMATCH",
                message: "Pi model settlement does not match the adapter state",
                retryable: false
              }
            };
          }
          if (context.input.settlement.kind !== "success") {
            const settlement = context.input.settlement;
            return {
              kind: "turn_error",
              state: { ...state, phase: "failed" },
              error: {
                code: "PI_MODEL_SETTLEMENT_FAILED",
                // Settlement text is free-form; a turn error message is not.
                message: boundedPiErrorMessage(
                  settlement.kind === "error" ? settlement.message : settlement.reason,
                  `Pi model settlement ${settlement.kind}`
                ),
                retryable: false
              }
            };
          }
          const settlementRecord = exactRecord2(
            context.input.settlement.result,
            ["version", "message"],
            [],
            "piAgentCore.modelSettlement",
            "CORE_OUTPUT_INVALID"
          );
          if (settlementRecord.version !== 1 && settlementRecord.version !== PI_AGENT_CORE_MODEL_PROTOCOL_VERSION) {
            throw new Error("Pi model settlement version is unsupported");
          }
          let decodedMessage;
          try {
            decodedMessage = decodePiAgentCoreModelSettlement(settlementRecord);
          } catch (error) {
            if (error instanceof PiToolArgumentsEncodingError) {
              return {
                kind: "turn_error",
                state: { ...state, phase: "failed" },
                error: {
                  code: "PI_TOOL_CALL_INVALID",
                  message: "Pi tool call arguments are not valid encoded JSON",
                  retryable: false
                }
              };
            }
            throw new BoundaryFault("CORE_OUTPUT_INVALID", "Pi model settlement encoding is invalid", { cause: error });
          }
          const messageRecord = exactRecord2(
            decodedMessage,
            ["role", "content", "api", "provider", "model", "usage", "stopReason", "timestamp"],
            ["responseModel", "responseId", "errorMessage", "rawStopReason", "endTurn"],
            "piAgentCore.modelSettlement.message",
            "CORE_OUTPUT_INVALID"
          );
          if (messageRecord.role !== "assistant" || typeof messageRecord.api !== "string" || typeof messageRecord.provider !== "string" || typeof messageRecord.model !== "string" || !Array.isArray(messageRecord.content)) {
            throw new Error("Pi model settlement assistant message is invalid");
          }
          const metadataIsValid = [
            messageRecord.responseModel,
            messageRecord.responseId,
            messageRecord.errorMessage,
            messageRecord.rawStopReason
          ].every((value) => value === void 0 || typeof value === "string") && (messageRecord.endTurn === void 0 || typeof messageRecord.endTurn === "boolean");
          if (!metadataIsValid) {
            return {
              kind: "turn_error",
              state: { ...state, phase: "failed" },
              error: {
                code: "PI_MODEL_RESPONSE_INVALID",
                message: "Pi model response metadata is invalid",
                retryable: false
              }
            };
          }
          boundedSafeInteger(
            messageRecord.timestamp,
            0,
            "piAgentCore.modelSettlement.message.timestamp",
            "CORE_OUTPUT_INVALID"
          );
          const usageRecord = exactRecord2(
            messageRecord.usage,
            ["input", "output", "cacheRead", "cacheWrite", "totalTokens", "cost"],
            ["cacheWrite1h", "reasoning"],
            "piAgentCore.modelSettlement.message.usage",
            "CORE_OUTPUT_INVALID"
          );
          const costRecord = exactRecord2(
            usageRecord.cost,
            ["input", "output", "cacheRead", "cacheWrite", "total"],
            [],
            "piAgentCore.modelSettlement.message.usage.cost",
            "CORE_OUTPUT_INVALID"
          );
          const usageIsValid = [
            usageRecord.input,
            usageRecord.output,
            usageRecord.cacheRead,
            usageRecord.cacheWrite,
            usageRecord.totalTokens,
            usageRecord.cacheWrite1h,
            usageRecord.reasoning
          ].every((value) => value === void 0 || typeof value === "number" && Number.isSafeInteger(value) && value >= 0) && [
            costRecord.input,
            costRecord.output,
            costRecord.cacheRead,
            costRecord.cacheWrite,
            costRecord.total
          ].every(
            (value) => typeof value === "number" && Number.isFinite(value) && value >= 0
          );
          if (!usageIsValid) {
            return {
              kind: "turn_error",
              state: { ...state, phase: "failed" },
              error: {
                code: "PI_MODEL_RESPONSE_INVALID",
                message: "Pi model response usage is invalid",
                retryable: false
              }
            };
          }
          if (messageRecord.api !== modelConfiguration.api || messageRecord.provider !== modelConfiguration.provider || messageRecord.model !== modelConfiguration.id) {
            return {
              kind: "turn_error",
              state: { ...state, phase: "failed" },
              error: {
                code: "PI_MODEL_RESPONSE_MISMATCH",
                message: "Pi model response does not match the durable request",
                retryable: false
              }
            };
          }
          const stopReason = messageRecord.stopReason;
          if (stopReason === "aborted" || stopReason === "error") {
            const message = typeof messageRecord.errorMessage === "string" ? boundedPiErrorMessage(messageRecord.errorMessage, `Pi model ${stopReason}`) : `Pi model ${stopReason}`;
            return {
              kind: "turn_error",
              state: {
                version: PI_AGENT_CORE_STATE_VERSION,
                phase: "failed",
                messages: [...state.messages, encodePiAgentCoreAssistantMessage(messageRecord)],
                pendingToolCalls: []
              },
              error: {
                code: stopReason === "aborted" ? "PI_MODEL_ABORTED" : "PI_MODEL_ERROR",
                message,
                retryable: false
              }
            };
          }
          if (stopReason !== "stop" && stopReason !== "length" && stopReason !== "toolUse") {
            return {
              kind: "turn_error",
              state: { ...state, phase: "failed" },
              error: {
                code: "PI_MODEL_RESPONSE_UNSUPPORTED",
                message: "Pi model response stop reason is unsupported",
                retryable: false
              }
            };
          }
          const toolCalls = [];
          const validatedToolCalls = /* @__PURE__ */ new Map();
          const toolCallIds = /* @__PURE__ */ new Set();
          for (const priorMessage of state.messages) {
            if (priorMessage === null || typeof priorMessage !== "object" || Array.isArray(priorMessage) || priorMessage instanceof Uint8Array || priorMessage.role !== "assistant" || !Array.isArray(priorMessage.content)) {
              continue;
            }
            for (const priorBlock of priorMessage.content) {
              if (priorBlock !== null && typeof priorBlock === "object" && !Array.isArray(priorBlock) && !(priorBlock instanceof Uint8Array) && priorBlock.type === "toolCall" && typeof priorBlock.id === "string") {
                toolCallIds.add(priorBlock.id);
              }
            }
          }
          for (const [index, block] of messageRecord.content.entries()) {
            const contentRecord = exactRecord2(
              block,
              ["type"],
              [
                "text",
                "textSignature",
                "thinking",
                "thinkingSignature",
                "redacted",
                "id",
                "name",
                "arguments",
                "thoughtSignature",
                "namespace"
              ],
              `piAgentCore.modelSettlement.message.content[${index}]`,
              "CORE_OUTPUT_INVALID"
            );
            if (contentRecord.type === "text") {
              const textRecord = exactRecord2(
                block,
                ["type", "text"],
                ["textSignature"],
                `piAgentCore.modelSettlement.message.content[${index}]`,
                "CORE_OUTPUT_INVALID"
              );
              if (typeof textRecord.text !== "string" || textRecord.textSignature !== void 0 && typeof textRecord.textSignature !== "string") {
                throw new Error("Pi text content is invalid");
              }
              continue;
            }
            if (contentRecord.type === "thinking" && modelConfiguration.reasoning) {
              const thinkingRecord = exactRecord2(
                block,
                ["type", "thinking"],
                ["thinkingSignature", "redacted"],
                `piAgentCore.modelSettlement.message.content[${index}]`,
                "CORE_OUTPUT_INVALID"
              );
              if (typeof thinkingRecord.thinking !== "string" || thinkingRecord.thinkingSignature !== void 0 && typeof thinkingRecord.thinkingSignature !== "string" || thinkingRecord.redacted !== void 0 && typeof thinkingRecord.redacted !== "boolean") {
                throw new Error("Pi thinking content is invalid");
              }
              continue;
            }
            if (contentRecord.type === "toolCall") {
              const toolCallRecord = exactRecord2(
                block,
                ["type", "id", "name", "arguments"],
                ["thoughtSignature", "namespace"],
                `piAgentCore.modelSettlement.message.content[${index}]`,
                "CORE_OUTPUT_INVALID"
              );
              if (typeof toolCallRecord.id !== "string" || toolCallRecord.id.length === 0 || typeof toolCallRecord.name !== "string" || toolCallRecord.name.length === 0 || toolCallRecord.name.length > 256 || toolCallRecord.arguments === null || typeof toolCallRecord.arguments !== "object" || Array.isArray(toolCallRecord.arguments) || toolCallRecord.arguments instanceof Uint8Array || Object.getPrototypeOf(toolCallRecord.arguments) !== Object.prototype && Object.getPrototypeOf(toolCallRecord.arguments) !== null || toolCallRecord.thoughtSignature !== void 0 && typeof toolCallRecord.thoughtSignature !== "string" || toolCallRecord.namespace !== void 0 && typeof toolCallRecord.namespace !== "string") {
                return {
                  kind: "turn_error",
                  state: { ...state, phase: "failed" },
                  error: {
                    code: "PI_TOOL_CALL_INVALID",
                    message: "Pi tool call identity or arguments are invalid",
                    retryable: false
                  }
                };
              }
              if (toolCallIds.has(toolCallRecord.id)) {
                return {
                  kind: "turn_error",
                  state: { ...state, phase: "failed" },
                  error: {
                    code: "PI_TOOL_CALL_DUPLICATE",
                    message: "Pi model response contains a duplicate tool call identity",
                    retryable: false
                  }
                };
              }
              if (!toolRegistry.has(toolCallRecord.name)) {
                return {
                  kind: "turn_error",
                  state: { ...state, phase: "failed" },
                  error: {
                    code: "PI_TOOL_UNREGISTERED",
                    message: "Pi model response requested an unregistered tool",
                    retryable: false
                  }
                };
              }
              let validatedArguments;
              try {
                const runtimeTool = runtimeTools.find((tool) => tool.name === toolCallRecord.name);
                if (runtimeTool === void 0) throw new Error("registered runtime tool is missing");
                validatedArguments = encodePiJson(validateToolArguments(
                  runtimeTool,
                  {
                    ...toolCallRecord,
                    arguments: validatePiJson(toolCallRecord.arguments)
                  }
                ));
                if (validatedArguments === null || typeof validatedArguments !== "object" || Array.isArray(validatedArguments) || validatedArguments instanceof Uint8Array) {
                  throw new Error("validated tool arguments are not a record");
                }
              } catch {
                return {
                  kind: "turn_error",
                  state: { ...state, phase: "failed" },
                  error: {
                    code: "PI_TOOL_CALL_INVALID",
                    message: "Pi tool call arguments failed the registered schema",
                    retryable: false
                  }
                };
              }
              const validatedToolCall = normalizeProtocolValue({
                ...toolCallRecord,
                arguments: validatedArguments
              });
              toolCallIds.add(toolCallRecord.id);
              toolCalls.push(normalizeProtocolValue({
                ...toolCallRecord,
                arguments: encodePiJson(toolCallRecord.arguments)
              }));
              validatedToolCalls.set(toolCallRecord.id, validatedToolCall);
              continue;
            }
            throw new Error("Pi model-only settlement contains unsupported content");
          }
          const assistant = decodedMessage;
          if (toolCalls.length > 0 !== (stopReason === "toolUse")) {
            return {
              kind: "turn_error",
              state: { ...state, phase: "failed" },
              error: {
                code: "PI_TOOL_CALL_STOP_REASON_MISMATCH",
                message: "Pi tool calls do not match the model stop reason",
                retryable: false
              }
            };
          }
          if (toolCalls.length > 0) {
            const durableAssistant = encodePiAgentCoreAssistantMessage(messageRecord);
            return {
              kind: "tool_requests",
              state: {
                version: PI_AGENT_CORE_STATE_VERSION,
                phase: "waiting_tools",
                messages: [...state.messages, durableAssistant],
                pendingToolCalls: structuredClone(toolCalls)
              },
              requests: toolCalls.map((toolCall) => ({
                service: "external-tool",
                operation: "call",
                replayPolicy: toolRegistry.get(
                  toolCall.name
                ).replayPolicy,
                payload: {
                  protocol: "pi-agent-core",
                  version: 1,
                  toolCall: structuredClone(validatedToolCalls.get(
                    toolCall.id
                  ))
                }
              }))
            };
          }
          let modelCalls = 0;
          const settledModelStream = () => {
            modelCalls += 1;
            const stream = createAssistantMessageEventStream();
            stream.push({
              type: "done",
              reason: stopReason,
              message: structuredClone(assistant)
            });
            return stream;
          };
          const settledPrefix = transcriptPrefix([]);
          const loopMessages = await runAgentLoopContinue(
            {
              // These are the adapter's previously validated durable messages.
              messages: [
                ...settledPrefix,
                ...decodePiAgentCoreModelContext({ messages: state.messages }).messages
              ],
              tools: []
            },
            loopConfiguration,
            async () => void 0,
            context.signal,
            settledModelStream
          );
          if (modelCalls !== 1 || loopMessages.length !== 1 || loopMessages[0]?.role !== "assistant") {
            throw new Error("Pi model settlement did not complete exactly one bounded turn");
          }
          const { thinkingLevel, ...settledMessage } = loopMessages[0];
          if (thinkingLevel !== void 0 && thinkingLevel !== "off") {
            throw new Error("Pi model settlement completed with an unexpected thinking level");
          }
          const completedMessage = encodePiAgentCoreAssistantMessage(settledMessage);
          return {
            kind: "turn_complete",
            state: {
              version: PI_AGENT_CORE_STATE_VERSION,
              phase: "complete",
              messages: [...state.messages, completedMessage],
              pendingToolCalls: []
            },
            result: {
              version: PI_AGENT_CORE_MODEL_PROTOCOL_VERSION,
              message: structuredClone(completedMessage)
            }
          };
        }
        if (context.input.kind === "tool_settlements") {
          const results = context.input.results;
          const stoppedAtFailure = results.length > 0 && results.length < state.pendingToolCalls.length && results[results.length - 1].settlement.kind !== "success";
          if (state.phase !== "waiting_tools" || state.pendingToolCalls.length === 0 || results.length !== state.pendingToolCalls.length && !stoppedAtFailure) {
            return {
              kind: "turn_error",
              state: { ...state, phase: "failed" },
              error: {
                code: "PI_TOOL_SETTLEMENT_MISMATCH",
                message: "Pi tool settlements do not match the durable tool queue",
                retryable: false
              }
            };
          }
          const toolResultMessages = [];
          let lastTimestamp = lastTranscriptTimestamp(state.messages);
          for (const [index, entry] of context.input.results.entries()) {
            const expectedCall = state.pendingToolCalls[index];
            if (entry.request.service !== "external-tool") {
              return {
                kind: "turn_error",
                state: { ...state, phase: "failed" },
                error: {
                  code: "PI_TOOL_SETTLEMENT_MISMATCH",
                  message: "Pi tool settlement identity or input is invalid",
                  retryable: false
                }
              };
            }
            const expectedCallRecord = exactRecord2(
              expectedCall,
              ["type", "id", "name", "arguments"],
              ["thoughtSignature", "namespace"],
              `piAgentCore.state.pendingToolCalls[${index}]`,
              "CORE_OUTPUT_INVALID"
            );
            if (entry.settlement.kind !== "success") {
              const failure = unsuccessfulToolResultMessage(
                expectedCallRecord,
                entry.settlement,
                lastTimestamp
              );
              toolResultMessages.push(failure);
              continue;
            }
            const resultRecord = exactRecord2(
              entry.settlement.result,
              ["version", "toolCallId", "toolName", "content", "isError", "timestamp"],
              ["details", "detailsEncoding"],
              `piAgentCore.toolSettlements[${index}].result`,
              "CORE_OUTPUT_INVALID"
            );
            if (resultRecord.version !== 1 || resultRecord.toolCallId !== expectedCallRecord.id || resultRecord.toolName !== expectedCallRecord.name || !Array.isArray(resultRecord.content) || typeof resultRecord.isError !== "boolean") {
              return {
                kind: "turn_error",
                state: { ...state, phase: "failed" },
                error: {
                  code: "PI_TOOL_RESULT_INVALID",
                  message: "Pi tool result does not match its durable tool call",
                  retryable: false
                }
              };
            }
            const timestamp2 = boundedSafeInteger(
              resultRecord.timestamp,
              0,
              `piAgentCore.toolSettlements[${index}].result.timestamp`,
              "CORE_OUTPUT_INVALID"
            );
            lastTimestamp = timestamp2;
            const content = [];
            let invalidContent = false;
            for (const [contentIndex, block] of resultRecord.content.entries()) {
              const contentRecord = exactRecord2(
                block,
                ["type"],
                ["text", "textSignature", "data", "mimeType"],
                `piAgentCore.toolSettlements[${index}].result.content[${contentIndex}]`,
                "CORE_OUTPUT_INVALID"
              );
              if (contentRecord.type === "text") {
                const textRecord = exactRecord2(
                  block,
                  ["type", "text"],
                  ["textSignature"],
                  `piAgentCore.toolSettlements[${index}].result.content[${contentIndex}]`,
                  "CORE_OUTPUT_INVALID"
                );
                if (typeof textRecord.text !== "string" || textRecord.textSignature !== void 0 && typeof textRecord.textSignature !== "string") {
                  invalidContent = true;
                  break;
                }
                content.push(normalizeProtocolValue(textRecord));
                continue;
              }
              if (contentRecord.type === "image" && modelConfiguration.input.includes("image")) {
                const imageRecord = exactRecord2(
                  block,
                  ["type", "data", "mimeType"],
                  [],
                  `piAgentCore.toolSettlements[${index}].result.content[${contentIndex}]`,
                  "CORE_OUTPUT_INVALID"
                );
                if (typeof imageRecord.data !== "string" || typeof imageRecord.mimeType !== "string") {
                  invalidContent = true;
                  break;
                }
                content.push(normalizeProtocolValue(imageRecord));
                continue;
              }
              invalidContent = true;
              break;
            }
            if (invalidContent) {
              return {
                kind: "turn_error",
                state: { ...state, phase: "failed" },
                error: {
                  code: "PI_TOOL_RESULT_INVALID",
                  message: "Pi tool result contains unsupported or malformed content",
                  retryable: false
                }
              };
            }
            toolResultMessages.push(normalizeProtocolValue({
              role: "toolResult",
              toolCallId: resultRecord.toolCallId,
              toolName: resultRecord.toolName,
              content,
              ...resultRecord.details === void 0 ? {} : { details: normalizeProtocolValue(resultRecord.details) },
              ...resultRecord.detailsEncoding === void 0 ? {} : { detailsEncoding: resultRecord.detailsEncoding },
              isError: resultRecord.isError,
              timestamp: timestamp2
            }));
          }
          for (let index = results.length; index < state.pendingToolCalls.length; index += 1) {
            toolResultMessages.push(unsuccessfulToolResultMessage(
              exactRecord2(
                state.pendingToolCalls[index],
                ["type", "id", "name", "arguments"],
                ["thoughtSignature", "namespace"],
                `piAgentCore.state.pendingToolCalls[${index}]`,
                "CORE_OUTPUT_INVALID"
              ),
              null,
              lastTimestamp
            ));
          }
          const continuationMessages = [...state.messages, ...toolResultMessages];
          let capturedContext;
          let modelCalls = 0;
          let modelMismatch = false;
          const timestamp = toolResultMessages.at(-1).timestamp;
          const captureModelBoundary = (model, piContext) => {
            modelCalls += 1;
            if (model.id !== piModel.id || model.api !== piModel.api || model.provider !== piModel.provider) {
              modelMismatch = true;
            }
            capturedContext = capturedModelContext(piContext, runtimePrefix.length);
            const stream = createAssistantMessageEventStream();
            const aborted = {
              role: "assistant",
              content: [],
              api: piModel.api,
              provider: piModel.provider,
              model: piModel.id,
              usage: {
                input: 0,
                output: 0,
                cacheRead: 0,
                cacheWrite: 0,
                totalTokens: 0,
                cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 }
              },
              stopReason: "aborted",
              errorMessage: "model request captured by the bounded adapter",
              timestamp
            };
            stream.push({ type: "error", reason: "aborted", error: aborted });
            return stream;
          };
          await runAgentLoopContinue(
            {
              // Restore costs at the existing durable-transcript/Pi boundary.
              messages: [
                ...runtimePrefix,
                ...decodePiAgentCoreModelContext({ messages: continuationMessages }).messages
              ],
              tools: runtimeTools
            },
            loopConfiguration,
            async () => void 0,
            context.signal,
            captureModelBoundary
          );
          if (capturedContext === void 0 || modelCalls !== 1 || modelMismatch) {
            return {
              kind: "turn_error",
              state: { ...state, phase: "failed" },
              error: {
                code: "PI_MODEL_REQUEST_MISMATCH",
                message: "Pi tool continuation did not produce one configured model request",
                retryable: false
              }
            };
          }
          const normalizedContext = encodePiAgentCoreModelContext(capturedContext);
          return {
            kind: "model_request",
            state: {
              version: PI_AGENT_CORE_STATE_VERSION,
              phase: "waiting_model",
              messages: structuredClone(normalizedContext.messages),
              pendingToolCalls: []
            },
            request: {
              service: "model",
              operation: modelOperation,
              replayPolicy: "never",
              payload: {
                protocol: "pi-agent-core",
                version: PI_AGENT_CORE_MODEL_PROTOCOL_VERSION,
                packageVersion: PI_AGENT_CORE_PACKAGE_VERSION,
                model: modelConfiguration,
                context: normalizedContext
              }
            }
          };
        }
        return {
          kind: "turn_error",
          state: { ...state, phase: "failed" },
          error: {
            code: "PI_STATE_MISMATCH",
            message: "Pi adapter received an unsupported continuation",
            retryable: false
          }
        };
      }
    };
  };
  Object.defineProperty(factory, "modelPayloadCodec", { value: Object.freeze(modelPayloadCodec) });
  Object.defineProperty(factory, "normalizeSettlement", { value: normalizePiAgentCoreSettlement });
  return factory;
}

// internal/conformance/workerd/fixture/pi-worker.entry.ts
var counter = 0;
async function denied(operation2) {
  try {
    await operation2();
    return false;
  } catch {
    return true;
  }
}
async function runAgentTurn() {
  const hooks = [];
  const model = {
    id: "phase0-deterministic-model",
    api: "circulusd-model-gateway",
    provider: "circulusd",
    reasoning: false,
    input: ["text"],
    contextWindow: 4096,
    maxTokens: 512
  };
  const coreFactory = createPiAgentCoreFactory({
    systemPrompt: "You are the deterministic Phase 0A conformance agent.",
    model,
    tools: [{
      name: "echo",
      description: "Echo one text value",
      parameters: {
        type: "object",
        properties: { text: { type: "string" } },
        required: ["text"],
        additionalProperties: false
      },
      replayPolicy: "safe"
    }]
  });
  const identity = {
    sessionId: "session_phase0",
    runtimeRevisionDigest: `sha256:${"a".repeat(64)}`,
    adapterAbiVersion: 2,
    checkpointSchemaVersion: 2
  };
  const registration = (id, priority) => ({
    manifest: { id, priority, tools: [], patchableFields: {} },
    create: () => ({
      async initialize() {
        hooks.push(`${id}:initialize`);
      },
      async beforeAgentStart() {
        hooks.push(`${id}:beforeAgentStart`);
      },
      async beforeTurn() {
        hooks.push(`${id}:beforeTurn`);
      },
      async beforeModelRequest() {
        hooks.push(`${id}:beforeModelRequest`);
      },
      async afterModelResponse() {
        hooks.push(`${id}:afterModelResponse`);
      },
      async beforeToolCall() {
        hooks.push(`${id}:beforeToolCall`);
      },
      async afterToolCall() {
        hooks.push(`${id}:afterToolCall`);
      },
      async afterTurn() {
        hooks.push(`${id}:afterTurn`);
      }
    })
  });
  const engines = [];
  for (let index = 0; index < 4; index += 1) {
    const engine = new LowLevelPiAgentEngine(identity, coreFactory);
    engine.registerExtension(registration("b", 20));
    engine.registerExtension(registration("a", 10));
    engines.push(engine);
  }
  const authority = () => createOpaqueTurnAuthority(new Uint8Array([1, 2, 3]));
  const genesis = await engines[0].createGenesisCheckpoint({
    turnId: "turn_phase0",
    input: { prompt: "hello", timestamp: 17e11 },
    initialCoreState: createPiAgentCoreInitialState()
  });
  const firstModel = await engines[0].step({ authority: authority(), checkpoint: genesis });
  if (firstModel.kind !== "effect_request" || firstModel.request.service !== "model" || firstModel.checkpoint.adapterAbiVersion !== 2 || firstModel.checkpoint.checkpointSchemaVersion !== 2) {
    throw new Error("pinned Pi adapter did not emit its first model boundary");
  }
  const tool = await engines[1].step({
    authority: authority(),
    checkpoint: firstModel.checkpoint,
    settlement: {
      requestDigest: firstModel.request.requestDigest,
      outcome: {
        kind: "success",
        result: encodePiAgentCoreModelSettlement({
          role: "assistant",
          content: [{
            type: "toolCall",
            id: "phase0_echo_1",
            name: "echo",
            arguments: { text: "hello" }
          }],
          api: model.api,
          provider: model.provider,
          model: model.id,
          usage: {
            input: 1,
            output: 1,
            cacheRead: 0,
            cacheWrite: 0,
            totalTokens: 2,
            cost: { input: 1e-6, output: 2e-6, cacheRead: 0, cacheWrite: 0, total: 3e-6 }
          },
          stopReason: "toolUse",
          timestamp: 1700000000001
        })
      }
    }
  });
  if (tool.kind !== "effect_request" || tool.request.service === "model") {
    throw new Error("pinned Pi adapter did not emit the tool boundary");
  }
  const secondModel = await engines[2].step({
    authority: authority(),
    checkpoint: tool.checkpoint,
    settlement: {
      requestDigest: tool.request.requestDigest,
      outcome: {
        kind: "success",
        result: {
          version: 1,
          toolCallId: "phase0_echo_1",
          toolName: "echo",
          content: [{ type: "text", text: "hello" }],
          isError: false,
          timestamp: 1700000000002
        }
      }
    }
  });
  if (secondModel.kind !== "effect_request" || secondModel.request.service !== "model") {
    throw new Error("pinned Pi adapter did not resume with its second model boundary");
  }
  const completed = await engines[3].step({
    authority: authority(),
    checkpoint: secondModel.checkpoint,
    settlement: {
      requestDigest: secondModel.request.requestDigest,
      outcome: {
        kind: "success",
        result: encodePiAgentCoreModelSettlement({
          role: "assistant",
          content: [{ type: "text", text: "done" }],
          api: model.api,
          provider: model.provider,
          model: model.id,
          usage: {
            input: 2,
            output: 1,
            cacheRead: 0,
            cacheWrite: 0,
            totalTokens: 3,
            cost: { input: 2e-6, output: 2e-6, cacheRead: 0, cacheWrite: 0, total: 4e-6 }
          },
          stopReason: "stop",
          timestamp: 1700000000003
        })
      }
    }
  });
  const trace = [
    firstModel.request.service,
    tool.request.service,
    secondModel.request.service,
    completed.kind
  ];
  return {
    completed: completed.kind === "turn_complete",
    modelBoundaries: trace.filter((entry) => entry === "model").length,
    toolRequests: trace.filter((entry) => entry === "external-tool").length,
    trace,
    hooks
  };
}
async function runStableBrokerTurn(env) {
  if (env.MODEL === void 0 || typeof env.MODEL.fetch !== "function" || env.MCP === void 0 || typeof env.MCP.fetch !== "function") {
    throw new Error("stable broker bindings are missing");
  }
  if (env.MARKER !== "identity-a" && env.MARKER !== "identity-b") {
    throw new Error("stable broker identity is invalid");
  }
  const identity = env.MARKER;
  const model = {
    id: "phase0-stable-broker-model",
    api: "circulusd-model-gateway",
    provider: "circulusd",
    reasoning: false,
    input: ["text"],
    contextWindow: 4096,
    maxTokens: 512
  };
  const coreFactory = createPiAgentCoreFactory({
    systemPrompt: "Use the stable Phase 0A mock broker bindings.",
    model,
    tools: [{
      name: "echo",
      description: "Echo one identity",
      parameters: {
        type: "object",
        properties: { text: { type: "string", enum: [identity] } },
        required: ["text"],
        additionalProperties: false
      },
      replayPolicy: "safe"
    }]
  });
  const engineIdentity = {
    sessionId: `session_phase0_${identity.replace("-", "_")}`,
    runtimeRevisionDigest: `sha256:${"b".repeat(64)}`,
    adapterAbiVersion: 2,
    checkpointSchemaVersion: 2
  };
  const engines = Array.from(
    { length: 4 },
    () => new LowLevelPiAgentEngine(engineIdentity, coreFactory)
  );
  const timestampBase = identity === "identity-a" ? 1700000001e3 : 1700000002e3;
  const genesis = await engines[0].createGenesisCheckpoint({
    turnId: `turn_phase0_${identity.replace("-", "_")}`,
    input: { prompt: identity, timestamp: timestampBase - 1 },
    initialCoreState: createPiAgentCoreInitialState()
  });
  const firstModel = await engines[0].step({
    authority: createOpaqueTurnAuthority(new Uint8Array([4, 5, 6])),
    checkpoint: genesis
  });
  if (firstModel.kind !== "effect_request" || firstModel.request.service !== "model") {
    throw new Error("stable broker turn did not emit its first model request");
  }
  let firstModelResponse;
  let firstModelEnvelope;
  let initialModelAttempts = 0;
  while (initialModelAttempts < 8) {
    initialModelAttempts += 1;
    const response = await env.MODEL.fetch("https://model.phase0.invalid/complete", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ identity, request: firstModel.request })
    });
    const envelope = await response.json();
    if (response.status === 202) {
      if (envelope.requestDigest !== firstModel.request.requestDigest || envelope.stage !== "rendezvous-pending" || envelope.settlement !== void 0) {
        throw new Error("stable model binding returned an invalid rendezvous response");
      }
      continue;
    }
    firstModelResponse = response;
    firstModelEnvelope = envelope;
    break;
  }
  if (firstModelResponse === void 0 || firstModelEnvelope === void 0 || !firstModelResponse.ok || firstModelEnvelope.requestDigest !== firstModel.request.requestDigest || firstModelEnvelope.stage !== "model-tool" || firstModelEnvelope.settlement === null || typeof firstModelEnvelope.settlement !== "object") {
    throw new Error("stable model binding returned an uncorrelated first settlement");
  }
  const tool = await engines[1].step({
    authority: createOpaqueTurnAuthority(new Uint8Array([4, 5, 6])),
    checkpoint: firstModel.checkpoint,
    settlement: {
      requestDigest: firstModel.request.requestDigest,
      outcome: { kind: "success", result: firstModelEnvelope.settlement }
    }
  });
  if (tool.kind !== "effect_request" || tool.request.service !== "external-tool") {
    throw new Error("stable broker turn did not emit its MCP tool request");
  }
  const toolResponse = await env.MCP.fetch("https://mcp.phase0.invalid/call", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ identity, request: tool.request })
  });
  const toolEnvelope = await toolResponse.json();
  if (!toolResponse.ok || toolEnvelope.requestDigest !== tool.request.requestDigest || toolEnvelope.stage !== "mcp-echo" || toolEnvelope.settlement === null || typeof toolEnvelope.settlement !== "object") {
    throw new Error("stable MCP binding returned an uncorrelated tool settlement");
  }
  const secondModel = await engines[2].step({
    authority: createOpaqueTurnAuthority(new Uint8Array([4, 5, 6])),
    checkpoint: tool.checkpoint,
    settlement: {
      requestDigest: tool.request.requestDigest,
      outcome: { kind: "success", result: toolEnvelope.settlement }
    }
  });
  if (secondModel.kind !== "effect_request" || secondModel.request.service !== "model") {
    throw new Error("stable broker turn did not emit its continuation model request");
  }
  const secondModelResponse = await env.MODEL.fetch("https://model.phase0.invalid/complete", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ identity, request: secondModel.request })
  });
  const secondModelEnvelope = await secondModelResponse.json();
  if (!secondModelResponse.ok || secondModelEnvelope.requestDigest !== secondModel.request.requestDigest || secondModelEnvelope.stage !== "model-complete" || secondModelEnvelope.settlement === null || typeof secondModelEnvelope.settlement !== "object") {
    throw new Error("stable model binding returned an uncorrelated final settlement");
  }
  const completed = await engines[3].step({
    authority: createOpaqueTurnAuthority(new Uint8Array([4, 5, 6])),
    checkpoint: secondModel.checkpoint,
    settlement: {
      requestDigest: secondModel.request.requestDigest,
      outcome: { kind: "success", result: secondModelEnvelope.settlement }
    }
  });
  return {
    identity,
    completed: completed.kind === "turn_complete",
    initialModelAttempts,
    trace: [
      firstModel.request.service,
      tool.request.service,
      secondModel.request.service,
      completed.kind
    ],
    brokerTrace: [firstModelEnvelope.stage, toolEnvelope.stage, secondModelEnvelope.stage]
  };
}
var pi_worker_entry_default = {
  async fetch(request, env) {
    const path = new URL(request.url).pathname;
    if (path === "/identity") {
      return Response.json({ marker: env.MARKER });
    }
    if (path === "/counter") {
      counter += 1;
      return Response.json({ count: counter });
    }
    if (path === "/agent-turn") {
      return Response.json(await runAgentTurn());
    }
    if (path === "/stable-broker-turn") {
      if (env.MODEL === void 0 || typeof env.MODEL.fetch !== "function" || env.MCP === void 0 || typeof env.MCP.fetch !== "function") {
        return Response.json({ code: "missing_binding" }, { status: 503 });
      }
      return Response.json(await runStableBrokerTurn(env));
    }
    if (path === "/outbound") {
      const fetchDenied = await denied(
        () => fetch("https://192.0.2.1/", { signal: AbortSignal.timeout(250) })
      );
      const webSocketDenied = await denied(
        () => new Promise((resolve, reject) => {
          const socket = new WebSocket("wss://192.0.2.1/");
          const timeout = setTimeout(() => {
            socket.close();
            reject(new Error("WebSocket did not settle"));
          }, 250);
          socket.addEventListener("open", () => {
            clearTimeout(timeout);
            resolve();
          }, { once: true });
          socket.addEventListener("error", () => {
            clearTimeout(timeout);
            reject(new Error("WebSocket denied"));
          }, { once: true });
        })
      );
      const rawSocketDenied = await denied(async () => {
        const { connect } = await import("cloudflare:sockets");
        const socket = connect({ hostname: "192.0.2.1", port: 9 });
        await Promise.race([
          socket.opened,
          new Promise(
            (_resolve, reject) => setTimeout(() => reject(new Error("raw socket did not settle")), 250)
          )
        ]);
        await socket.close();
      });
      return Response.json({ fetchDenied, webSocketDenied, rawSocketDenied });
    }
    return new Response("not found", { status: 404 });
  }
};
export {
  pi_worker_entry_default as default
};
