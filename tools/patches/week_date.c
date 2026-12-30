/* Our own date_text_make (0x08191cb8): the date as year, ISO week and weekday, "2026-W01-4", where the
   firmware writes day, month and year. The same arguments and the same answer, 1 if there is a text; the order that
   the settings ask for and the sign between the numbers don't matter here.

   tools/patch.py compiles this into one piece without a linker, so there is one function, no constant tables and
   no library: divisions are by constants alone, which take none. */

/* the weekday of a year's last day, 0 for a Sunday */
#define LAST(year) (((year) + (year) / 4 - (year) / 100 + (year) / 400) % 7)

int run(unsigned year, unsigned month, unsigned day, unsigned sign, char *to, unsigned room) {
	unsigned leap = !(year % 4) && (year % 100 || !(year % 400));
	unsigned in_year = (367 * month - 362) / 12 + day - (month > 2 ? 2 - leap : 0);
	unsigned weekday = (LAST(year - 1) + in_year + 6) % 7 + 1;
	unsigned week = (in_year + 10 - weekday) / 7, weeks;

	(void)sign;
	if (!to || room < 11)
		return 0;
	if (!week) {
		year--;
		week = 53;
	}
	/* a year has 53 weeks if it ends on a Thursday or begins on one */
	weeks = LAST(year) == 4 || LAST(year - 1) == 3 ? 53 : 52;
	if (week > weeks) {
		if (in_year > 7) {
			year++;
			week = 1;
		} else
			week = weeks;
	}
	to[0] = '0' + year / 1000 % 10;
	to[1] = '0' + year / 100 % 10;
	to[2] = '0' + year / 10 % 10;
	to[3] = '0' + year % 10;
	to[4] = '-';
	to[5] = 'W';
	to[6] = '0' + week / 10;
	to[7] = '0' + week % 10;
	to[8] = '-';
	to[9] = '0' + weekday;
	to[10] = 0;
	return 1;
}
