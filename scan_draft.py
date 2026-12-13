#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
草稿体检工具
============
用途：检查 database.db 里主观题的作答是否还活着。

背景：某个版本的自动保存(草稿)存在缺陷，会把「自评理由」误写进「作答内容」字段。
      但直接点「提交」的作答不受影响，正文完好保存在另一张表里。

本工具只读取，不修改任何数据。

用法：把本文件放到 class-web 文件夹里，双击 scan_draft.bat 运行；
      或在命令行执行： python scan_draft.py
"""
import os
import sqlite3
import sys

OUT = []


def log(s=''):
    print(s)
    OUT.append(s)


def find_db():
    here = os.path.dirname(os.path.abspath(__file__))
    cands = [
        os.path.join(here, 'database.db'),
        os.path.join(os.path.dirname(here), 'class_web_backups', 'database.db'),
        os.path.join(here, 'backups', 'database.db'),
    ]
    hits = [p for p in cands if os.path.exists(p)]
    return hits


def has_col(conn, table, col):
    try:
        cols = [r[1] for r in conn.execute("PRAGMA table_info(%s)" % table)]
        return col in cols
    except Exception:
        return False


def main():
    log('=' * 62)
    log('  草稿体检 - 检查主观题作答是否幸存')
    log('=' * 62)
    log()

    dbs = find_db()
    if not dbs:
        log('[!] 没找到 database.db')
        log('    请把本工具放在 class-web 文件夹内运行。')
        return

    # 优先用最新的备份（如果主库更小，备份可能更全）
    def size(p):
        try:
            return os.path.getsize(p)
        except Exception:
            return 0

    # 主库优先；只有主库缺失/为空时才退回最大的备份，避免体检到旧数据
    _main = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'database.db')
    if _main in dbs and size(_main) > 0:
        db = _main
    else:
        dbs.sort(key=size, reverse=True)
        db = dbs[0]
    log('数据库: %s' % db)
    log('大小  : %d 字节' % size(db))
    if len(dbs) > 1:
        log('（另有 %d 个备份，本工具只检查最大的这个）' % (len(dbs) - 1))
    log()

    try:
        # 只读工具必须以 ro 打开，避免占用写锁 / 意外改动数据
        conn = sqlite3.connect('file:%s?mode=ro' % db.replace('\\', '/'), uri=True)
        conn.row_factory = sqlite3.Row
    except Exception as e:
        log('[!] 打开失败: %s' % e)
        return

    # 表是否存在
    need = ['papers', 'paper_problems', 'paper_drafts', 'paper_answers']
    miss = []
    for t in need:
        try:
            conn.execute("SELECT 1 FROM %s LIMIT 1" % t).fetchone()
        except Exception:
            miss.append(t)
    if miss:
        log('[!] 缺少表: %s —— 可能还没用过试卷功能，或版本过旧。' % ', '.join(miss))
        conn.close()
        return

    papers = conn.execute("SELECT * FROM papers ORDER BY id").fetchall()
    log('试卷数: %d' % len(papers))
    log()

    total_bad = 0
    total_ok = 0
    total_saved = 0

    for p in papers:
        pid = p['id']
        probs = conn.execute(
            "SELECT * FROM paper_problems WHERE paper_id=? ORDER BY order_index", (pid,)
        ).fetchall()
        subjs = [x for x in probs if x['qtype'] == 'subjective']
        if not subjs:
            continue

        log('─' * 62)
        log('【试卷 %d】%s' % (pid, p['title']))
        log('─' * 62)

        # 谁在这张卷上有草稿
        rows = conn.execute(
            "SELECT * FROM paper_drafts WHERE paper_id=?", (pid,)
        ).fetchall()
        if not rows:
            log('  （没有草稿记录）')
            log()
            continue

        users = sorted(set(r['user_id'] for r in rows))
        # 客观题草稿：旧版只有 q_ 字段，不参与覆盖，完好无损
        obj_total = 0
        obj_ok = 0
        for pr in probs:
            if pr['qtype'] == 'subjective':
                continue
            for uid in users:
                d = conn.execute(
                    "SELECT * FROM paper_drafts WHERE paper_id=? AND user_id=? AND problem_id=?",
                    (pid, uid, pr['id'])
                ).fetchone()
                if not d:
                    continue
                obj_total += 1
                if (d['answer'] or '').strip():
                    obj_ok += 1
        if obj_total:
            log('  【客观题草稿】共 %d 条，完好 %d 条 —— 这类不受旧版缺陷影响' % (obj_total, obj_ok))
            if obj_ok == obj_total:
                log('     ✅ 全部可用，作答内容原样保留')
            else:
                log('     ⚠️ 有 %d 条是空的（本来就没填，不是丢失）' % (obj_total - obj_ok))
            log()

        for uid in users:
            try:
                u = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
                uname = (u['student_id'] if u else '?')
                if u and has_col(conn, 'users', 'username') and u['username']:
                    uname = u['username']
            except Exception:
                uname = '?'
            log('  用户 #%d (%s):' % (uid, uname))

            for pr in subjs:
                d = conn.execute(
                    "SELECT * FROM paper_drafts WHERE paper_id=? AND user_id=? AND problem_id=?",
                    (pid, uid, pr['id'])
                ).fetchone()
                if not d:
                    continue

                ans = (d['answer'] or '').strip()
                rsn = (d['self_reason'] or '').strip()

                # 先看正式提交里有没有（提交路径不受影响，正文完好）
                a = conn.execute(
                    "SELECT * FROM paper_answers WHERE paper_id=? AND user_id=? AND problem_id=?"
                    " ORDER BY id DESC LIMIT 1", (pid, uid, pr['id'])
                ).fetchone()
                submitted = a is not None and (a['answer'] or '').strip()

                if submitted:
                    total_saved += 1
                    log('    ✅ 第%d题《%s》—— 已提交，正文完好保存在成绩记录里'
                        % (pr['order_index'] + 1, pr['title']))
                    log('       正文: %s' % (a['answer'][:60].replace('\n', ' ')))
                    continue

                if not ans:
                    total_bad += 1
                    log('    ❌ 第%d题《%s》—— 未提交，且草稿正文是空的（已丢失）'
                        % (pr['order_index'] + 1, pr['title']))
                elif ans == rsn:
                    total_bad += 1
                    log('    ❌ 第%d题《%s》—— 未提交，草稿正文被自评理由覆盖（已丢失）'
                        % (pr['order_index'] + 1, pr['title']))
                    log('       残留内容其实就是理由: %s' % (ans[:50].replace('\n', ' ')))
                else:
                    total_ok += 1
                    log('    ✅ 第%d题《%s》—— 未提交，但草稿正文完好'
                        % (pr['order_index'] + 1, pr['title']))
                    log('       正文: %s' % (ans[:60].replace('\n', ' ')))
            log()

    log('=' * 62)
    log('  汇总')
    log('=' * 62)
    log('  已提交、正文完好 : %d' % total_saved)
    log('  草稿正文完好     : %d' % total_ok)
    log('  正文已丢失       : %d  ← 仅限主观题' % total_bad)
    log()
    if total_bad:
        log('  说明：丢失的那部分正文从未写入过数据库，本工具无法找回。')
        log('        原因是旧版自动保存把「自评理由」写进了「作答」字段，')
        log('        而正确答案在覆盖发生时就已经不在库里了。')
        log()
        log('  唯一可能的来源：如果答题的浏览器页面还没关闭，')
        log('        内容可能还在页面输入框里，先别刷新，复制出来。')
    else:
        log('  没有发现丢失的作答。')

    conn.close()

    # 落盘
    try:
        out = os.path.join(os.path.dirname(os.path.abspath(__file__)), '草稿体检报告.txt')
        with open(out, 'w', encoding='utf-8') as f:
            f.write('\n'.join(OUT))
        print()
        print('报告已保存到: %s' % out)
    except Exception as e:
        print('保存报告失败: %s' % e)


if __name__ == '__main__':
    try:
        main()
    except Exception as e:
        print('运行出错: %s' % e)
    if sys.platform.startswith('win'):
        try:
            input('\n按回车键关闭...')
        except Exception:
            pass
