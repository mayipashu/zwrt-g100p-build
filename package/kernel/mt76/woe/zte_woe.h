/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __MT7996_ZTE_WOE_H
#define __MT7996_ZTE_WOE_H

struct mt76_wcid;
struct mt7996_dev;
struct mt7996_phy;
struct mt7996_sta;
struct mt7996_sta_link;
struct ieee80211_vif;
struct ieee80211_sta;
struct rate_info;

#ifdef CONFIG_MT7996_ZTE_WOE

bool mt7996_zte_tcf_active(struct mt7996_dev *dev);
void mt7996_zte_woe_ps_event(struct mt7996_dev *dev,
			     struct mt7996_sta_link *link, bool asleep, bool from_mcu);

void mt7996_zte_woe_reconcile(struct mt7996_dev *dev,
			      struct ieee80211_vif *vif, struct ieee80211_sta *sta);
void mt7996_zte_woe_init(struct mt7996_dev *dev);
void mt7996_zte_woe_attach_queues(struct mt7996_dev *dev,
				  struct mt7996_phy *phy2);
void mt7996_zte_woe_quiesce(struct mt7996_dev *dev, bool probe_failed);
void mt7996_zte_woe_exit(struct mt7996_dev *dev);

bool mt7996_zte_woe_tx_free_collect(struct mt7996_dev *dev, u16 token_id);
void mt7996_zte_woe_check_tx_ba(struct mt7996_dev *dev,
				struct mt76_wcid *wcid, u8 tid);
bool mt7996_zte_woe_should_poll_sta(struct mt7996_dev *dev, u16 wcid);
bool mt7996_zte_woe_rx_rate_cached(struct mt7996_dev *dev, u16 wcid,
				   struct rate_info *rate, bool store);

void mt7996_zte_mld5_unpin(struct ieee80211_vif *vif, const u8 *bssid,
			    u8 bss_idx);
void mt7996_zte_woe_vif_update(struct mt7996_dev *dev,
			       struct ieee80211_vif *vif,
			       u8 bss_idx, u8 band_idx,
			       const u8 *bssid, bool valid);
void mt7996_zte_woe_vif_remove(struct mt7996_dev *dev,
			       struct ieee80211_vif *vif, u8 band_idx);
int mt7996_zte_woe_sta_update(struct mt7996_dev *dev,
			       struct ieee80211_vif *vif,
			       struct ieee80211_sta *sta, bool valid);
void mt7996_zte_woe_ba_start(struct mt7996_dev *dev,
			     struct ieee80211_vif *vif,
			     u16 wcid, u8 tid, u16 buf_size, u16 ssn);
void mt7996_zte_woe_ba_stop(struct mt7996_dev *dev,
			    struct ieee80211_vif *vif,
			    u16 wcid, u8 tid);
void mt7996_zte_woe_ba_bar(struct mt7996_dev *dev,
			   struct mt7996_sta *msta,
			   u16 wcid, u8 tid, u16 ssn);

void mt7996_zte_woe_ser_enter(struct mt7996_dev *dev);

#else

static inline void mt7996_zte_woe_ps_event(struct mt7996_dev *dev,
					   struct mt7996_sta_link *link,
					   bool asleep, bool from_mcu)
{
}

static inline void mt7996_zte_woe_reconcile(struct mt7996_dev *dev,
			      struct ieee80211_vif *vif, struct ieee80211_sta *sta)
{
}
static inline void mt7996_zte_woe_init(struct mt7996_dev *dev) { (void)dev; }
static inline void mt7996_zte_woe_attach_queues(struct mt7996_dev *dev,
						struct mt7996_phy *phy2)
{
	(void)dev;
	(void)phy2;
}
static inline void mt7996_zte_woe_quiesce(struct mt7996_dev *dev, bool probe_failed) { }
static inline void mt7996_zte_woe_exit(struct mt7996_dev *dev) { (void)dev; }
static inline bool
mt7996_zte_woe_tx_free_collect(struct mt7996_dev *dev, u16 token_id)
{
	(void)dev;
	(void)token_id;
	return false;
}
static inline void
mt7996_zte_woe_check_tx_ba(struct mt7996_dev *dev,
			   struct mt76_wcid *wcid, u8 tid)
{
	(void)dev;
	(void)wcid;
	(void)tid;
}
static inline bool
mt7996_zte_woe_should_poll_sta(struct mt7996_dev *dev, u16 wcid)
{
	(void)dev;
	(void)wcid;
	return true;
}
static inline bool
mt7996_zte_woe_rx_rate_cached(struct mt7996_dev *dev, u16 wcid,
			      struct rate_info *rate, bool store)
{
	(void)dev;
	(void)wcid;
	(void)rate;
	(void)store;
	return false;
}
static inline void mt7996_zte_mld5_unpin(struct ieee80211_vif *vif,
					  const u8 *bssid, u8 bss_idx)
{
}
static inline void mt7996_zte_woe_vif_update(struct mt7996_dev *dev,
					     struct ieee80211_vif *vif,
					     u8 bss_idx, u8 band_idx,
					     const u8 *bssid, bool valid)
{
	(void)dev;
	(void)vif;
	(void)bss_idx;
	(void)band_idx;
	(void)bssid;
	(void)valid;
}
static inline void mt7996_zte_woe_vif_remove(struct mt7996_dev *dev,
					     struct ieee80211_vif *vif,
					     u8 band_idx)
{
	(void)dev;
	(void)vif;
	(void)band_idx;
}
static inline int mt7996_zte_woe_sta_update(struct mt7996_dev *dev,
					     struct ieee80211_vif *vif,
					     struct ieee80211_sta *sta, bool valid)
{
	return -EOPNOTSUPP;
}
static inline void mt7996_zte_woe_ba_start(struct mt7996_dev *dev,
					   struct ieee80211_vif *vif,
					   u16 wcid, u8 tid,
					   u16 buf_size, u16 ssn)
{
	(void)dev;
	(void)vif;
	(void)wcid;
	(void)tid;
	(void)buf_size;
	(void)ssn;
}
static inline void mt7996_zte_woe_ba_stop(struct mt7996_dev *dev,
					  struct ieee80211_vif *vif,
					  u16 wcid, u8 tid)
{
	(void)dev;
	(void)vif;
	(void)wcid;
	(void)tid;
}
static inline void mt7996_zte_woe_ba_bar(struct mt7996_dev *dev,
					 struct mt7996_sta *msta,
					 u16 wcid, u8 tid, u16 ssn)
{
	(void)dev;
	(void)msta;
	(void)wcid;
	(void)tid;
	(void)ssn;
}
static inline void mt7996_zte_woe_ser_enter(struct mt7996_dev *dev) { (void)dev; }

#endif /* CONFIG_MT7996_ZTE_WOE */
#endif /* __MT7996_ZTE_WOE_H */
