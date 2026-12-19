package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"fwpt-auth/internal/store/testdb"
)

func TestOAuthBinding_StrictOneToOneAndOrphanProtection(t *testing.T) {
	db, _, err := testdb.Open()
	if err != nil {
		t.Fatalf("testdb.Open: %v", err)
	}
	defer db.Close()

	st, err := NewWithDB(db)
	if err != nil {
		t.Fatalf("NewWithDB: %v", err)
	}
	ctx := context.Background()

	alice, err := st.RegisterUser(ctx, "alice_oauth", "AlicePass#1", "13800010001", "alice_oauth@fwpt.cn", "Alice", "127.0.0.1")
	if err != nil {
		t.Fatalf("RegisterUser alice: %v", err)
	}
	bob, err := st.RegisterUser(ctx, "bob_oauth", "BobPass#2", "13800010002", "bob_oauth@fwpt.cn", "Bob", "127.0.0.1")
	if err != nil {
		t.Fatalf("RegisterUser bob: %v", err)
	}

	// 1. Alice binds WeChat 1-to-1
	b1, err := st.BindOAuthStrict(ctx, alice.ID, ProviderWeChatMP, "wx_open_alice", "union_alice", "AliceWX", "", "127.0.0.1")
	if err != nil {
		t.Fatalf("BindOAuthStrict alice wechat: %v", err)
	}
	if b1.UserID != alice.ID || b1.Provider != ProviderWeChatMP {
		t.Fatalf("unexpected binding: %+v", b1)
	}

	// 2. Same Alice can ALSO bind 1 Alipay simultaneously
	bAli, err := st.BindOAuthStrict(ctx, alice.ID, ProviderAlipay, "ali_open_alice", "", "AliceAli", "", "127.0.0.1")
	if err != nil {
		t.Fatalf("BindOAuthStrict alice alipay: %v", err)
	}
	if bAli.UserID != alice.ID || bAli.Provider != ProviderAlipay {
		t.Fatalf("unexpected alipay binding: %+v", bAli)
	}

	// 3. Idempotent re-bind of same (alice, wechat_mp, wx_open_alice) succeeds and updates nickname
	b1Again, err := st.BindOAuthStrict(ctx, alice.ID, ProviderWeChatMP, "wx_open_alice", "union_alice", "AliceWX2", "", "127.0.0.1")
	if err != nil || b1Again.Nickname != "AliceWX2" {
		t.Fatalf("idempotent re-bind failed: b=%+v err=%v", b1Again, err)
	}

	// 4. Bob tries to steal Alice's WeChat openid -> ErrOAuthAlreadyBound
	if _, err := st.BindOAuthStrict(ctx, bob.ID, ProviderWeChatMP, "wx_open_alice", "", "Bob", "", "127.0.0.1"); !errors.Is(err, ErrOAuthAlreadyBound) {
		t.Fatalf("expected ErrOAuthAlreadyBound, got %v", err)
	}

	// 5. Alice tries to bind a SECOND WeChat openid without unbinding first -> ErrUserAlreadyBoundProvider
	if _, err := st.BindOAuthStrict(ctx, alice.ID, ProviderWeChatMP, "wx_open_second", "", "Alice2", "", "127.0.0.1"); !errors.Is(err, ErrUserAlreadyBoundProvider) {
		t.Fatalf("expected ErrUserAlreadyBoundProvider, got %v", err)
	}

	// 6. Lookup by openid returns Alice for both WeChat and Alipay
	_, uWX, err := st.GetOAuthBindingByOpenID(ctx, ProviderWeChatMP, "wx_open_alice")
	if err != nil || uWX.ID != alice.ID {
		t.Fatalf("GetOAuthBindingByOpenID wechat failed: u=%+v err=%v", uWX, err)
	}
	_, uAli, err := st.GetOAuthBindingByOpenID(ctx, ProviderAlipay, "ali_open_alice")
	if err != nil || uAli.ID != alice.ID {
		t.Fatalf("GetOAuthBindingByOpenID alipay failed: u=%+v err=%v", uAli, err)
	}

	// 7. List bindings returns 2 providers
	list, err := st.ListOAuthBindingsByUser(ctx, alice.ID)
	if err != nil || len(list) != 2 {
		t.Fatalf("ListOAuthBindingsByUser expected 2, got %d err=%v", len(list), err)
	}

	// 8. Alice has password credentials -> can unbind WeChat cleanly
	if err := st.UnbindOAuthStrict(ctx, alice.ID, ProviderWeChatMP, "127.0.0.1"); err != nil {
		t.Fatalf("UnbindOAuthStrict alice wechat: %v", err)
	}
	// Now Bob CAN bind the released wx_open_alice
	if _, err := st.BindOAuthStrict(ctx, bob.ID, ProviderWeChatMP, "wx_open_alice", "", "BobWX", "", "127.0.0.1"); err != nil {
		t.Fatalf("Bob bind released openid failed: %v", err)
	}

	// 9. OAuth-only user (no password) cannot unbind their sole login method!
	elder, _, err := st.RegisterUserWithOAuth(ctx, ProviderWeChatMP, "wx_open_elder", "", "长辈账号", "", "127.0.0.1")
	if err != nil {
		t.Fatalf("RegisterUserWithOAuth elder: %v", err)
	}
	if err := st.UnbindOAuthStrict(ctx, elder.ID, ProviderWeChatMP, "127.0.0.1"); !errors.Is(err, ErrCannotUnbindLastLogin) {
		t.Fatalf("expected ErrCannotUnbindLastLogin for sole WeChat user, got %v", err)
	}

	// Once elder ALSO binds Alipay, unbinding WeChat IS allowed because Alipay remains
	if _, err := st.BindOAuthStrict(ctx, elder.ID, ProviderAlipay, "ali_open_elder", "", "长辈支付宝", "", "127.0.0.1"); err != nil {
		t.Fatalf("elder bind alipay: %v", err)
	}
	if err := st.UnbindOAuthStrict(ctx, elder.ID, ProviderWeChatMP, "127.0.0.1"); err != nil {
		t.Fatalf("elder unbind wechat with alipay backup failed: %v", err)
	}
	// Now unbinding the last remaining Alipay must again be blocked!
	if err := st.UnbindOAuthStrict(ctx, elder.ID, ProviderAlipay, "127.0.0.1"); !errors.Is(err, ErrCannotUnbindLastLogin) {
		t.Fatalf("expected ErrCannotUnbindLastLogin for last remaining Alipay, got %v", err)
	}

	// 10. DeleteAccount releases remaining OAuth bindings
	if err := st.DeleteAccount(ctx, alice.ID, "AlicePass#1", "127.0.0.1"); err != nil {
		t.Fatalf("DeleteAccount alice: %v", err)
	}
	if _, _, err := st.GetOAuthBindingByOpenID(ctx, ProviderAlipay, "ali_open_alice"); !errors.Is(err, ErrOAuthNotBound) {
		t.Fatalf("expected deleted account alipay binding to be removed, got err=%v", err)
	}
}

func TestOAuthQRSession_AtomicConsume(t *testing.T) {
	db, _, err := testdb.Open()
	if err != nil {
		t.Fatalf("testdb.Open: %v", err)
	}
	defer db.Close()
	st, err := NewWithDB(db)
	if err != nil {
		t.Fatalf("NewWithDB: %v", err)
	}
	ctx := context.Background()

	now := time.Now()
	if err := st.CreateOAuthQRSession(ctx, OAuthQRSession{
		Ticket:        "qr_atomic_1",
		Provider:      ProviderWeChatMP,
		ClientID:      "fwpt-portal",
		RedirectURI:   "https://fwpt.cn/auth/callback",
		CodeChallenge: "chg",
		Scope:         "openid profile",
		Status:        QRStatusPending,
		CreatedAt:     now,
		ExpiresAt:     now.Add(2 * time.Minute),
	}); err != nil {
		t.Fatalf("CreateOAuthQRSession: %v", err)
	}

	if _, err := st.ConsumeConfirmedOAuthQRSession(ctx, "qr_atomic_1"); err == nil {
		t.Fatalf("expected pending QR session to reject consume")
	}

	if _, err := st.UpdateOAuthQRSession(ctx, "qr_atomic_1", func(s *OAuthQRSession) error {
		s.Status = QRStatusConfirmed
		s.UserID = "usr_123"
		return nil
	}); err != nil {
		t.Fatalf("UpdateOAuthQRSession: %v", err)
	}

	got, err := st.ConsumeConfirmedOAuthQRSession(ctx, "qr_atomic_1")
	if err != nil || got.UserID != "usr_123" {
		t.Fatalf("first consume failed: got=%+v err=%v", got, err)
	}
	if _, err := st.ConsumeConfirmedOAuthQRSession(ctx, "qr_atomic_1"); !errors.Is(err, ErrTicketInvalid) {
		t.Fatalf("second consume must fail with ErrTicketInvalid, got %v", err)
	}
}
