use craft_anything_decompile::mangled::neutral;
use craft_anything_decompile::score::address_in;

#[test]
fn every_compilers_names_come_to_one_form() {
    let is = |n: &str, to: &str| assert!(neutral(n).is_some_and(|k| k.starts_with(to)), "{n}: {:?}", neutral(n));
    for n in ["Draw__4FireFi", "_ZN4Fire4DrawEi", "_ZNK4Fire4DrawEi"] {
        is(n, "?Draw@Fire@@");
    }
    for n in ["Put_out__Fv", "_Z7Put_outv", "_ZL7Put_outv"] {
        is(n, "?Put_out@@");
    }
    for n in ["__ct__4FireFv", "_ZN4FireC1Ev", "_ZN4FireC2Ev"] {
        is(n, "??0Fire@@");
    }
    for n in ["__dt__Q2_4City4FireFv", "_ZN4City4FireD1Ev"] {
        is(n, "??1Fire@City@@");
    }
    for n in ["__VTABLE__4Fire", "_ZTV4Fire"] {
        is(n, "??_7Fire@@");
    }
    for n in ["sub_60101234__14Class_60102000Fi", "_ZN14Class_6010200012sub_60101234Ei"] {
        assert_eq!(neutral(n).as_deref().and_then(address_in), Some(0x6010_1234));
    }
    for n in ["memcpy", "__16_ll_cmple", "_ll_mul", "?Draw@Fire@@QAEXXZ", "printf__2", "a__b"] {
        assert_eq!(neutral(n), None, "{n}");
    }
}
