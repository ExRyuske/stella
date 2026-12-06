#!/bin/sh
# Миграция настроек Stella между версиями и удаление устаревшего пакета zapret (v1).

# Анонимные секции (ручной `uci add`) — в постоянные имена: на них держатся id узлов и кэш.
/usr/bin/stella migrate >/dev/null 2>&1

# DNS теперь одна цепочка (вкладка DNS): прежние «через VPN» и «напрямую» больше не нужны.
uci -q delete stella.main.dns_remote
uci -q delete stella.main.dns_direct
# Обновления — одним расписанием (update_interval) вместо отдельных у подписок, списков и версий.
uci -q delete stella.main.sub_interval
uci -q delete stella.main.lists_interval
uci -q delete stella.main.upgrade_interval
# Исключения Zapret — всегда оба списка, настройки больше нет.
uci -q delete stella.main.zapret_exclude
# Блокировки DoH больше нет.
uci -q delete stella.main.block_doh

# Узлы WARP из v0.1.18 — без отметки warp: узнаются по ключу сервера Cloudflare в ссылке.
for s in $(uci -q show stella | sed -n "s/^stella\.\([^.]*\)\.link='wireguard:.*publickey=bmXOC%2BF1FxEMF9dyiK2H5%2F1SUtzH0JuVo51h2wPfgyo%3D.*/\1/p"); do
	uci -q set "stella.$s.warp=1"
done

# Переход на Zapret 2 (nfqws2): убираем несовместимые пути/параметры Zapret 1 (--dpi-desync).
case "$(uci -q get stella.main.zapret_bin)" in
	/opt/zapret/nfq/nfqws|/usr/bin/nfqws) uci -q delete stella.main.zapret_bin ;;
esac
case "$(uci -q get stella.main.zapret_opts)" in
	*--dpi-desync*)
		uci -q delete stella.main.zapret_opts
		uci -q delete stella.main.zapret_strategy ;;
esac
case "$(uci -q get stella.main.zapret_games)" in
	Gv*) uci -q set stella.main.zapret_games=games ;;
esac
case "$(uci -q get stella.main.zapret_discord)" in
	Dv*) uci -q set stella.main.zapret_discord=Discord_fixed ;;
esac
if [ -f /etc/stella/zapret/catalog.json ] && grep -q -- '--dpi-desync' /etc/stella/zapret/catalog.json 2>/dev/null; then
	rm -f /etc/stella/zapret/catalog.json /etc/stella/zapret/results.json
fi
uci -q commit stella

# После установки zapret2 останавливаем и удаляем старый пакет zapret (v1), если он остался.
if [ "$1" = "--drop-zapret1" ] && apk info -e zapret2 >/dev/null 2>&1; then
	/etc/init.d/zapret stop >/dev/null 2>&1 || true
	/etc/init.d/zapret disable >/dev/null 2>&1 || true
	nft delete table inet zapret 2>/dev/null || true
	if apk info -e zapret >/dev/null 2>&1; then
		apk del zapret >/dev/null 2>&1 || true
	fi
fi

exit 0
