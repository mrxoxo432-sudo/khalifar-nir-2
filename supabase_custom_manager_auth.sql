-- ============================================================================
-- KHALIFAR NIR-2 | CUSTOM TABLE-BASED MANAGER AUTH & MEAL MANAGEMENT SCHEMA
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ১. মেম্বার বা ছাত্রদের টেবিল (১ম, ২য় ও ৩য় তলার জন্য)
CREATE TABLE IF NOT EXISTS public.members (
    id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
    floor INTEGER NOT NULL CHECK (floor IN (1, 2, 3)),
    room_no TEXT NOT NULL,
    name TEXT NOT NULL,
    is_active BOOLEAN DEFAULT true,
    created_at TIMESTAMPTZ DEFAULT now()
);

-- ২. প্রতিদিনের মিল এন্ট্রি ও স্ট্যাটাস টেবিল (pending, approved, rejected)
CREATE TABLE IF NOT EXISTS public.meal_entries (
    id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
    entry_date DATE NOT NULL,
    floor INTEGER NOT NULL CHECK (floor IN (1, 2, 3)),
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
    entered_by_room TEXT NOT NULL,
    entered_by_name TEXT NOT NULL,
    approved_by TEXT,
    approved_at TIMESTAMPTZ,
    rejected_by TEXT,
    rejected_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ DEFAULT now(),
    updated_at TIMESTAMPTZ DEFAULT now(),
    UNIQUE(entry_date, floor)
);

-- ৩. প্রতিটি মেম্বারের প্রতিদিনের মিলের বিস্তারিত
CREATE TABLE IF NOT EXISTS public.meal_items (
    id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
    entry_id UUID REFERENCES public.meal_entries(id) ON DELETE CASCADE,
    member_id UUID REFERENCES public.members(id) ON DELETE SET NULL,
    room_no TEXT NOT NULL,
    member_name TEXT NOT NULL,
    sokal BOOLEAN DEFAULT false,
    dupur BOOLEAN DEFAULT false,
    raat BOOLEAN DEFAULT false,
    is_guest BOOLEAN DEFAULT false
);

-- ৪. কাস্টম ম্যানেজার একাউন্ট টেবিল (Supabase Auth ছাড়া সরাসরি ডাটাবেজ ভিত্তিক)
-- পুরনো auth.users রেফারেন্স থাকলে ক্লিন করে নতুন করে তৈরি করা হচ্ছে
DROP TABLE IF EXISTS public.managers CASCADE;

CREATE TABLE public.managers (
    id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    full_name TEXT NOT NULL,
    room_no TEXT,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
    role TEXT DEFAULT 'manager',
    approved_by TEXT,
    approved_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ DEFAULT now()
);

-- ডিফল্ট প্রাইমারি সুপার-ম্যানেজার একাউন্ট (প্রথমবার লগইন করে অন্যদের রিকোয়েস্ট একসেপ্ট করার জন্য)
-- Username: admin | Password: admin12345 (লগইন করার পর বা SQL থেকে পরিবর্তনযোগ্য)
INSERT INTO public.managers (username, password_hash, full_name, room_no, status, role, approved_by)
VALUES (
    'admin',
    crypt('admin12345', gen_salt('bf')),
    'Chief Mess Manager',
    'Office',
    'approved',
    'super_manager',
    'SYSTEM'
)
ON CONFLICT (username) DO NOTHING;

-- ৫. সিকিউর সার্ভার-সাইড রেজিস্ট্রেশন ও লগইন ফাংশন (RPC)

-- নতুন ম্যানেজার রেজিস্ট্রেশন রিকোয়েস্ট সাবমিট (Pending অবস্থায় সেভ হবে)
CREATE OR REPLACE FUNCTION public.request_manager_registration(
    p_username TEXT,
    p_password TEXT,
    p_full_name TEXT,
    p_room_no TEXT DEFAULT ''
)
RETURNS JSONB AS $$
DECLARE
    clean_user TEXT;
    new_id UUID;
BEGIN
    clean_user := lower(regexp_replace(trim(COALESCE(p_username, '')), '[^a-z0-9_]', '', 'g'));

    IF length(clean_user) < 3 THEN
        RETURN jsonb_build_object('success', false, 'message', 'ইউজারনেম কমপক্ষে ৩ অক্ষরের হতে হবে (ইংরেজি অক্ষর ও সংখ্যা)');
    END IF;

    IF length(COALESCE(p_password, '')) < 6 THEN
        RETURN jsonb_build_object('success', false, 'message', 'পাসওয়ার্ড কমপক্ষে ৬ অক্ষরের হতে হবে');
    END IF;

    IF trim(COALESCE(p_full_name, '')) = '' THEN
        RETURN jsonb_build_object('success', false, 'message', 'আপনার পূর্ণ নাম লিখুন');
    END IF;

    IF EXISTS (SELECT 1 FROM public.managers WHERE username = clean_user) THEN
        RETURN jsonb_build_object('success', false, 'message', 'এই ইউজারনেমটি ইতিমধ্যে ব্যবহৃত হয়েছে, অন্য ইউজারনেম দিন');
    END IF;

    INSERT INTO public.managers (username, password_hash, full_name, room_no, status)
    VALUES (
        clean_user,
        crypt(p_password, gen_salt('bf')),
        trim(p_full_name),
        trim(COALESCE(p_room_no, '')),
        'pending'
    )
    RETURNING id INTO new_id;

    RETURN jsonb_build_object(
        'success', true,
        'id', new_id,
        'message', 'রেজিস্ট্রেশন রিকোয়েস্ট পাঠানো হয়েছে! বর্তমান ম্যানেজার এপ্রুভ করলেই আপনি লগইন করতে পারবেন।'
    );
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- ম্যানেজার লগইন ভেরিফিকেশন ফাংশন
CREATE OR REPLACE FUNCTION public.authenticate_manager(
    p_username TEXT,
    p_password TEXT
)
RETURNS JSONB AS $$
DECLARE
    clean_user TEXT;
    mgr RECORD;
BEGIN
    clean_user := lower(trim(COALESCE(p_username, '')));

    SELECT id, username, password_hash, full_name, room_no, status, role
    INTO mgr
    FROM public.managers
    WHERE username = clean_user;

    IF NOT FOUND THEN
        RETURN jsonb_build_object('success', false, 'message', 'ইউজারনেম খুঁজে পাওয়া যায়নি');
    END IF;

    IF mgr.password_hash <> crypt(p_password, mgr.password_hash) THEN
        RETURN jsonb_build_object('success', false, 'message', 'ভুল পাসওয়ার্ড দিয়েছেন');
    END IF;

    IF mgr.status = 'pending' THEN
        RETURN jsonb_build_object('success', false, 'message', 'আপনার একাউন্টটি এখনো পেন্ডিং আছে। বর্তমান ম্যানেজার এপ্রুভ করলে লগইন করতে পারবেন।');
    END IF;

    IF mgr.status = 'rejected' THEN
        RETURN jsonb_build_object('success', false, 'message', 'আপনার ম্যানেজার রিকোয়েস্টটি বাতিল করা হয়েছে।');
    END IF;

    RETURN jsonb_build_object(
        'success', true,
        'manager', jsonb_build_object(
            'id', mgr.id,
            'username', mgr.username,
            'full_name', mgr.full_name,
            'room_no', mgr.room_no,
            'role', mgr.role
        )
    );
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- এক্সিস্টিং ম্যানেজার কর্তৃক নতুন ম্যানেজার একাউন্ট এপ্রুভ/রিজেক্ট/ডিলিট করার ফাংশন
CREATE OR REPLACE FUNCTION public.manage_manager_account(
    p_actor_id UUID,
    p_target_id UUID,
    p_action TEXT -- 'approve', 'reject', 'delete'
)
RETURNS JSONB AS $$
DECLARE
    actor RECORD;
BEGIN
    SELECT id, full_name, status INTO actor
    FROM public.managers
    WHERE id = p_actor_id AND status = 'approved';

    IF NOT FOUND THEN
        RETURN jsonb_build_object('success', false, 'message', 'অনুমোদিত ম্যানেজার পরিচয় পাওয়া যায়নি');
    END IF;

    IF p_action = 'approve' THEN
        UPDATE public.managers
        SET status = 'approved',
            approved_by = actor.full_name,
            approved_at = now()
        WHERE id = p_target_id;
        RETURN jsonb_build_object('success', true, 'message', 'নতুন ম্যানেজার একাউন্টটি এপ্রুভ করা হয়েছে!');
    ELSIF p_action = 'reject' THEN
        UPDATE public.managers
        SET status = 'rejected'
        WHERE id = p_target_id;
        RETURN jsonb_build_object('success', true, 'message', 'রিকোয়েস্টটি রিজেক্ট করা হয়েছে');
    ELSIF p_action = 'delete' THEN
        IF p_actor_id = p_target_id THEN
            RETURN jsonb_build_object('success', false, 'message', 'নিজের একাউন্ট ডিলিট করা যাবে না');
        END IF;
        DELETE FROM public.managers WHERE id = p_target_id;
        RETURN jsonb_build_object('success', true, 'message', 'ম্যানেজার একাউন্টটি রিমুভ করা হয়েছে');
    END IF;

    RETURN jsonb_build_object('success', false, 'message', 'অবৈধ অ্যাকশন');
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

GRANT EXECUTE ON FUNCTION public.request_manager_registration(TEXT, TEXT, TEXT, TEXT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.authenticate_manager(TEXT, TEXT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.manage_manager_account(UUID, UUID, TEXT) TO anon, authenticated;

-- ৬. সিকিউরিটি পলিসি (RLS - Custom Auth Compatible)
ALTER TABLE public.members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.meal_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.meal_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.managers ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "Public Read Members" ON public.members;
DROP POLICY IF EXISTS "Managers All Members" ON public.members;
DROP POLICY IF EXISTS "Public Read Approved Entries" ON public.meal_entries;
DROP POLICY IF EXISTS "Public Insert Pending Entries" ON public.meal_entries;
DROP POLICY IF EXISTS "Public Update Pending Entries" ON public.meal_entries;
DROP POLICY IF EXISTS "Managers All Entries" ON public.meal_entries;
DROP POLICY IF EXISTS "Public Read Items" ON public.meal_items;
DROP POLICY IF EXISTS "Public Insert Items" ON public.meal_items;
DROP POLICY IF EXISTS "Public Update Items" ON public.meal_items;
DROP POLICY IF EXISTS "Public Delete Items" ON public.meal_items;
DROP POLICY IF EXISTS "Managers All Items" ON public.meal_items;
DROP POLICY IF EXISTS "Managers Read Self" ON public.managers;
DROP POLICY IF EXISTS "Managers Insert Self" ON public.managers;

-- মেম্বার লিস্ট পলিসি
CREATE POLICY "Public Read Members" ON public.members FOR SELECT USING (true);
CREATE POLICY "Manage Members" ON public.members FOR ALL USING (true) WITH CHECK (true);

-- মিল এন্ট্রি পলিসি
CREATE POLICY "Read Meal Entries" ON public.meal_entries FOR SELECT USING (true);
CREATE POLICY "Insert Meal Entries" ON public.meal_entries FOR INSERT WITH CHECK (true);
CREATE POLICY "Update Meal Entries" ON public.meal_entries FOR UPDATE USING (true) WITH CHECK (true);
CREATE POLICY "Delete Meal Entries" ON public.meal_entries FOR DELETE USING (true);

-- মিল আইটেম পলিসি
CREATE POLICY "Read Meal Items" ON public.meal_items FOR SELECT USING (true);
CREATE POLICY "Insert Meal Items" ON public.meal_items FOR INSERT WITH CHECK (true);
CREATE POLICY "Update Meal Items" ON public.meal_items FOR UPDATE USING (true) WITH CHECK (true);
CREATE POLICY "Delete Meal Items" ON public.meal_items FOR DELETE USING (true);

-- ম্যানেজার তালিকা দেখার পলিসি (পাসওয়ার্ড হ্যাশ বাদে UI থেকে কলাম সিলেক্ট করা হবে)
CREATE POLICY "Read Managers List" ON public.managers FOR SELECT USING (true);

-- ৭. Realtime Publication সক্রিয়করণ
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_publication_tables WHERE pubname = 'supabase_realtime' AND tablename = 'meal_entries') THEN
        ALTER PUBLICATION supabase_realtime ADD TABLE public.meal_entries;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_publication_tables WHERE pubname = 'supabase_realtime' AND tablename = 'meal_items') THEN
        ALTER PUBLICATION supabase_realtime ADD TABLE public.meal_items;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_publication_tables WHERE pubname = 'supabase_realtime' AND tablename = 'members') THEN
        ALTER PUBLICATION supabase_realtime ADD TABLE public.members;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_publication_tables WHERE pubname = 'supabase_realtime' AND tablename = 'managers') THEN
        ALTER PUBLICATION supabase_realtime ADD TABLE public.managers;
    END IF;
END $$;

-- ৮. ৩য় তলার মেম্বার লিস্ট
DELETE FROM public.members WHERE floor = 3;
INSERT INTO public.members (floor, room_no, name) VALUES
(3, '301', 'ফাহিম ভাই'),
(3, '302', 'সাকিব ভাই'),
(3, '303', 'রোহান'),
(3, '304', 'ইউসুফ'),
(3, '305', 'মহারাজ'),
(3, '305', 'অপূর্ব'),
(3, '306', 'আব্দুর রহমান'),
(3, '307', 'রেজওয়ান'),
(3, '307', 'সৌরভ'),
(3, '308', 'শাদাব'),
(3, '309', 'রাফিদ'),
(3, '310', 'আরিফ'),
(3, '311', 'বিল্লাহ'),
(3, '312', 'জিহাদ'),
(3, '312', 'মাশরাফি'),
(3, '313', 'শাহী ভাই'),
(3, '314', 'সাকিব'),
(3, '315', 'অন্তুর');

-- ৯. গত ৩ দিনের (২৩, ২৪ ও ২৫ নভেম্বর ২০২৬) ভেরিফাইড মিল রেকর্ড
DO $$
DECLARE
    entry_23 UUID;
    entry_24 UUID;
    entry_25 UUID;
BEGIN
    INSERT INTO public.meal_entries (entry_date, floor, status, entered_by_room, entered_by_name, approved_by, approved_at)
    VALUES ('2026-11-23', 3, 'approved', '305', 'মহারাজ', 'Mess Manager', '2026-11-23 21:50:00+06')
    ON CONFLICT (entry_date, floor) DO UPDATE SET
        status = 'approved',
        entered_by_room = EXCLUDED.entered_by_room,
        entered_by_name = EXCLUDED.entered_by_name,
        approved_by = EXCLUDED.approved_by,
        approved_at = EXCLUDED.approved_at
    RETURNING id INTO entry_23;

    DELETE FROM public.meal_items WHERE entry_id = entry_23;
    INSERT INTO public.meal_items (entry_id, room_no, member_name, sokal, dupur, raat, is_guest) VALUES
    (entry_23, '301', 'ফাহিম ভাই', true, false, false, false),
    (entry_23, '302', 'সাকিব ভাই', false, false, false, false),
    (entry_23, '303', 'রোহান', false, true, true, false),
    (entry_23, '304', 'ইউসুফ', true, true, true, false),
    (entry_23, '305', 'মহারাজ', false, true, true, false),
    (entry_23, '305', 'অপূর্ব', true, true, true, false),
    (entry_23, '306', 'আব্দুর রহমান', false, false, false, false),
    (entry_23, '307', 'রেজওয়ান', false, true, true, false),
    (entry_23, '307', 'সৌরভ', true, true, true, false),
    (entry_23, '308', 'শাদাব', false, true, true, false),
    (entry_23, '309', 'রাফিদ', true, true, true, false),
    (entry_23, '310', 'আরিফ', true, true, true, false),
    (entry_23, '310', 'আরিফ (Extra)', true, false, false, true),
    (entry_23, '311', 'বিল্লাহ', true, true, true, false),
    (entry_23, '312', 'জিহাদ', false, true, true, false),
    (entry_23, '312', 'মাশরাফি', false, true, true, false),
    (entry_23, '313', 'শাহী ভাই', false, true, true, false),
    (entry_23, '314', 'সাকিব', true, true, true, false),
    (entry_23, '315', 'অন্তুর', false, false, false, false);

    INSERT INTO public.meal_entries (entry_date, floor, status, entered_by_room, entered_by_name, approved_by, approved_at)
    VALUES ('2026-11-24', 3, 'approved', '305', 'মহারাজ', 'Mess Manager', '2026-11-24 22:05:00+06')
    ON CONFLICT (entry_date, floor) DO UPDATE SET
        status = 'approved',
        entered_by_room = EXCLUDED.entered_by_room,
        entered_by_name = EXCLUDED.entered_by_name,
        approved_by = EXCLUDED.approved_by,
        approved_at = EXCLUDED.approved_at
    RETURNING id INTO entry_24;

    DELETE FROM public.meal_items WHERE entry_id = entry_24;
    INSERT INTO public.meal_items (entry_id, room_no, member_name, sokal, dupur, raat, is_guest) VALUES
    (entry_24, '301', 'ফাহিম ভাই', false, false, false, false),
    (entry_24, '302', 'সাকিব ভাই', false, false, false, false),
    (entry_24, '303', 'রোহান', true, true, true, false),
    (entry_24, '304', 'ইউসুফ', true, true, true, false),
    (entry_24, '305', 'মহারাজ', false, true, true, false),
    (entry_24, '305', 'অপূর্ব', true, true, true, false),
    (entry_24, '306', 'আব্দুর রহমান', false, true, true, false),
    (entry_24, '307', 'রেজওয়ান', false, true, true, false),
    (entry_24, '307', 'সৌরভ', true, true, true, false),
    (entry_24, '308', 'শাদাব', false, true, true, false),
    (entry_24, '309', 'রাফিদ', true, true, true, false),
    (entry_24, '310', 'আরিফ', true, true, true, false),
    (entry_24, '311', 'বিল্লাহ', false, true, true, false),
    (entry_24, '312', 'জিহাদ', true, true, true, false),
    (entry_24, '312', 'মাশরাফি', true, true, true, false),
    (entry_24, '313', 'শাহী ভাই', false, true, true, false),
    (entry_24, '314', 'সাকিব', true, true, true, false),
    (entry_24, '315', 'অন্তুর', false, false, false, false);

    INSERT INTO public.meal_entries (entry_date, floor, status, entered_by_room, entered_by_name, approved_by, approved_at)
    VALUES ('2026-11-25', 3, 'approved', '305', 'মহারাজ', 'Mess Manager', '2026-11-25 22:13:00+06')
    ON CONFLICT (entry_date, floor) DO UPDATE SET
        status = 'approved',
        entered_by_room = EXCLUDED.entered_by_room,
        entered_by_name = EXCLUDED.entered_by_name,
        approved_by = EXCLUDED.approved_by,
        approved_at = EXCLUDED.approved_at
    RETURNING id INTO entry_25;

    DELETE FROM public.meal_items WHERE entry_id = entry_25;
    INSERT INTO public.meal_items (entry_id, room_no, member_name, sokal, dupur, raat, is_guest) VALUES
    (entry_25, '301', 'ফাহিম ভাই', false, false, false, false),
    (entry_25, '302', 'সাকিব ভাই', false, false, false, false),
    (entry_25, '303', 'রোহান', false, true, true, false),
    (entry_25, '304', 'ইউসুফ', true, true, false, false),
    (entry_25, '305', 'মহারাজ', false, true, false, false),
    (entry_25, '305', 'অপূর্ব', true, true, true, false),
    (entry_25, '306', 'আব্দুর রহমান', false, true, true, false),
    (entry_25, '307', 'রেজওয়ান', false, true, true, false),
    (entry_25, '307', 'সৌরভ', false, true, true, false),
    (entry_25, '308', 'শাদাব', false, true, true, false),
    (entry_25, '309', 'রাফিদ', true, true, true, false),
    (entry_25, '310', 'আরিফ', true, true, false, false),
    (entry_25, '311', 'বিল্লাহ', true, true, true, false),
    (entry_25, '312', 'জিহাদ', false, true, true, false),
    (entry_25, '312', 'মাশরাফি', false, true, false, false),
    (entry_25, '313', 'শাহী ভাই', true, true, true, false),
    (entry_25, '314', 'সাকিব', true, true, true, false),
    (entry_25, '315', 'অন্তুর', false, false, false, false);
END $$;