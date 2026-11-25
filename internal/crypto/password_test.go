package crypto

import "testing"

func TestSM3StandardVectors(t *testing.T) {
	got := SM3Hex([]byte("abc"))
	want := "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
	if got != want {
		t.Fatalf("SM3(\"abc\") mismatch: got %s want %s", got, want)
	}

	gotLong := SM3Hex([]byte("abcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcd"))
	wantLong := "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732"
	if gotLong != wantLong {
		t.Fatalf("SM3 64B vector mismatch: got %s want %s", gotLong, wantLong)
	}
}

func TestPasswordVerifyAndUpgrade(t *testing.T) {
	sm3 := SM3Hex([]byte("pass123456"))
	ok, upg := VerifyPassword("pass123456", sm3, "SM3")
	if !ok || !upg {
		t.Fatalf("expected SM3 verify=true, upgrade=true; got ok=%v upg=%v", ok, upg)
	}
	bad, _ := VerifyPassword("wrong", sm3, "SM3")
	if bad {
		t.Fatal("expected wrong SM3 password to fail")
	}

	arg, err := HashArgon2id("Secret!2026")
	if err != nil {
		t.Fatalf("argon2 hash failed: %v", err)
	}
	ok, upg = VerifyPassword("Secret!2026", arg, "ARGON2ID")
	if !ok || upg {
		t.Fatalf("expected argon2 verify=true, upgrade=false; got ok=%v upg=%v", ok, upg)
	}
	if bad, _ := VerifyPassword("Secret!2025", arg, "ARGON2ID"); bad {
		t.Fatal("expected wrong argon2 password to fail")
	}
}
