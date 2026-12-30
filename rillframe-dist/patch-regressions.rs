// Proposed standalone hosted regression fixture. Source-only, no test executed here.
// Pin separate baseline/candidate Cargo-generated fixture lock to reviewed source lock subset.
fn crc_reference(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0x82f63b78 } else { crc >> 1 };
        }
    }
    !crc
}

#[test]
fn crc_known_vector_and_boundary_combine() {
    assert_eq!(crc_reference(b"123456789"), 0xe3069283);
    assert_eq!(crc32c::crc32c(b"123456789"), 0xe3069283);
    assert_eq!(crc32c::crc32c(b""), 0);
    let corpus: Vec<u8> = (0..=8192).map(|i| ((i * 37 + 11) & 255) as u8).collect();
    for offset in 0..16 {
        for len in [0,1,7,8,9,15,16,17,31,32,33,63,64,65,127,128,129,255,256,257,511,512,513,1023,1024,1025,4095,4096,4097] {
            let data = &corpus[offset..offset+len];
            let reference = crc_reference(data);
            assert_eq!(crc32c::crc32c(data), reference);
            for split in [0, len / 2, len.saturating_sub(1), len] {
                let (a,b) = data.split_at(split);
                let x = crc32c::crc32c(a);
                assert_eq!(crc32c::crc32c_append(x,b), reference);
                assert_eq!(crc32c::crc32c_combine(x,crc32c::crc32c(b),b.len()), reference);
            }
        }
    }
}

#[test]
fn escape_controls_and_shifted_boundary_buffers() {
    let controls: String = (0u8..32).map(char::from).collect();
    let mixed = format!("{controls}\"\\中😀");
    let mut cases = vec![String::new(), controls, mixed.clone(), "plain UTF8 中😀".to_owned()];
    for len in [1,7,8,9,15,16,17,31,32,33,63,64,65,127,128,129,255,256,257,1023,1024,1025] {
        cases.push("a".repeat(len));
        cases.push(format!("{}{}", "x".repeat(len), mixed));
    }
    for value in cases {
        let expected = serde_json::to_string(&value).unwrap();
        for offset in 0..32 {
            let padded = format!("{}{}", "a".repeat(offset),value);
            let shifted = &padded[offset..];
            let escaped = json_escape_simd::escape(shifted);
            assert_eq!(escaped,expected);
            assert_eq!(escape_simd::json::escape(shifted), expected);
            assert_eq!(serde_json::from_str::<String>(&escaped).unwrap(),value);
            for reserve in [0,1,64,512] {
                let prefix = b"prefix:";
                let mut buf = Vec::with_capacity(reserve);
                buf.extend_from_slice(prefix);
                json_escape_simd::escape_into(shifted,&mut buf);
                escape_simd::json::escape_into(shifted,&mut buf);
                assert_eq!(&buf[..prefix.len()],prefix);
                let mut expected_bytes = prefix.to_vec();
                expected_bytes.extend_from_slice(expected.as_bytes());
                expected_bytes.extend_from_slice(expected.as_bytes());
                assert_eq!(buf,expected_bytes);
            }
        }
    }
}

#[test]
fn source_map_json_escaping_roundtrip() {
    let content = "const quoted = \"中😀\";\n\\ \u{0}";
    let raw = serde_json::json!({
        "version":3, "file":"out.js", "sources":["a\"b.ts"],
        "sourcesContent":[content], "names":["quoted"], "mappings":"AAAAA"
    }).to_string();
    let a = oxc_sourcemap::SourceMap::from_json_string(&raw).unwrap();
    let encoded = a.to_json_string();
    let b = oxc_sourcemap::SourceMap::from_json_string(&encoded).unwrap();
    assert_eq!(b.get_file(),Some("out.js"));
    assert_eq!(b.get_sources().collect::<Vec<_>>(),vec!["a\"b.ts"]);
    assert_eq!(b.get_source_contents().collect::<Vec<_>>(),vec![Some(content)]);
    assert_eq!(b.get_names().collect::<Vec<_>>(),vec!["quoted"]);
    assert_eq!(a.get_tokens().len(),b.get_tokens().len());
    assert_eq!(b.get_tokens().len(),1);
}

#[test]
fn cpu_capability_report() {
    #[cfg(target_arch = "x86_64")]
    {
        println!("RF_CPU sse42={} sse2={} avx2={} avx512bw={} avx512vl={}",
                 std::arch::is_x86_feature_detected!("sse4.2"),
                 std::arch::is_x86_feature_detected!("sse2"),
                 std::arch::is_x86_feature_detected!("avx2"),
                 std::arch::is_x86_feature_detected!("avx512bw"),
                 std::arch::is_x86_feature_detected!("avx512vl"));
    }
    #[cfg(not(target_arch = "x86_64"))]
    panic!("expected x86_64 fixture runner");
}
